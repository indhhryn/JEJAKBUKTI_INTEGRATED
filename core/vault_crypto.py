"""Enkripsi vault AES-256-GCM dan distribusi kunci Shamir 2-dari-3.

Setiap batch memakai satu DEK acak. Share disimpan sebagai paket JSON bertanda
tangan tangan operator di tiga direktori kustodian. Direktori dapat diarahkan ke
perangkat/mount terpisah melalui JEJAKBUKTI_SHARE{1,2,3}_DIR.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Iterable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import db, sharing, signer
from .hashing import canonical, sha3_hex

ENCRYPTION_ALGORITHM = "AES-256-GCM"
SHARING_ALGORITHM = "Shamir-GF(p=2^256+297)"
THRESHOLD = 2
TOTAL_SHARES = 3
AAD_PREFIX = b"JEJAKBUKTI:VAULT:v1:"
PACKAGE_VERSION = 1


class VaultCryptoError(Exception):
    """Kesalahan enkripsi/dekripsi atau pemulihan kunci vault."""


def aad_for(batch_id: str, evidence_id: str) -> bytes:
    return AAD_PREFIX + f"{batch_id}:{evidence_id}".encode("utf-8")


def encrypt_bytes(plaintext: bytes, key: bytes, batch_id: str, evidence_id: str,
                  nonce: bytes | None = None) -> tuple[bytes, bytes]:
    if len(key) != 32:
        raise ValueError("Kunci AES-256 harus tepat 32 byte.")
    nonce = nonce or os.urandom(12)
    if len(nonce) != 12:
        raise ValueError("Nonce AES-GCM harus tepat 12 byte.")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad_for(batch_id, evidence_id))
    return nonce + ciphertext, nonce


def decrypt_bytes(blob: bytes, key: bytes, batch_id: str, evidence_id: str) -> bytes:
    if len(key) != 32 or len(blob) < 12 + 16:
        raise VaultCryptoError("Kunci atau ciphertext AES-GCM tidak valid/terlalu pendek.")
    try:
        return AESGCM(key).decrypt(blob[:12], blob[12:], aad_for(batch_id, evidence_id))
    except InvalidTag as exc:
        raise VaultCryptoError("Autentikasi AES-GCM gagal: ciphertext, nonce, AAD, atau kunci tidak cocok.") from exc


def _package_payload(package: dict) -> bytes:
    return canonical({k: v for k, v in package.items() if k != "signature"})


def create_share_packages_from_shares(batch_id: str, raw_shares: list[str], signer_id: str,
                                      algorithm: str, secret_key: bytes,
                                      threshold: int = THRESHOLD, total: int = TOTAL_SHARES) -> list[dict]:
    """Bungkus dan tandatangani share yang sudah dibangkitkan."""
    if len(raw_shares) != total:
        raise ValueError("Jumlah share tidak sama dengan parameter total.")
    packages = []
    for idx, share_text in enumerate(raw_shares, start=1):
        decoded = sharing.decode_share(share_text)
        if (decoded["seal_id"] != batch_id or decoded["x"] != idx
                or decoded["k"] != threshold or decoded["n"] != total):
            raise ValueError("Isi/parameter share tidak cocok dengan batch atau indeks kustodian.")
        package = {
            "format": "JEJAKBUKTI-VAULT-SHARE",
            "version": PACKAGE_VERSION,
            "batch_id": batch_id,
            "custodian_index": idx,
            "threshold": threshold,
            "total_shares": total,
            "sharing_algorithm": SHARING_ALGORITHM,
            "share": share_text,
            "signer_id": signer_id,
            "signer_algorithm": algorithm,
        }
        package["signature"] = signer.sign(algorithm, secret_key, _package_payload(package)).hex()
        packages.append(package)
    return packages


def create_share_packages(batch_id: str, key: bytes, signer_id: str, algorithm: str,
                          secret_key: bytes, threshold: int = THRESHOLD,
                          total: int = TOTAL_SHARES) -> list[dict]:
    if len(key) != 32:
        raise ValueError("DEK vault harus tepat 32 byte.")
    raw_shares = sharing.split(key, threshold, total, batch_id)
    return create_share_packages_from_shares(
        batch_id, raw_shares, signer_id, algorithm, secret_key, threshold, total
    )


def verify_share_package(package: dict, expected_batch_id: str | None = None) -> tuple[bool, str]:
    try:
        if package.get("format") != "JEJAKBUKTI-VAULT-SHARE" or package.get("version") != PACKAGE_VERSION:
            return False, "Format paket share tidak didukung."
        batch_id = package.get("batch_id")
        if expected_batch_id and batch_id != expected_batch_id:
            return False, "Paket share berasal dari batch lain."
        if package.get("sharing_algorithm") != SHARING_ALGORITHM:
            return False, "Algoritma Secret Sharing tidak cocok."
        decoded = sharing.decode_share(package["share"])
        if decoded["seal_id"] != batch_id:
            return False, "Identitas batch di dalam share tidak cocok."
        if decoded["x"] != int(package["custodian_index"]):
            return False, "Indeks kustodian tidak cocok dengan indeks share."
        if decoded["k"] != int(package["threshold"]) or decoded["n"] != int(package["total_shares"]):
            return False, "Parameter ambang share tidak konsisten."
        with db.connect() as c:
            officer = c.execute("SELECT algorithm, public_key FROM officers WHERE id=?", (package["signer_id"],)).fetchone()
        if officer is None or officer["algorithm"] != package["signer_algorithm"]:
            return False, "Identitas penandatangan share tidak ditemukan/tidak cocok."
        sig = bytes.fromhex(package["signature"])
        valid = signer.verify(package["signer_algorithm"], bytes.fromhex(officer["public_key"]),
                              _package_payload(package), sig)
        return (True, "Tanda tangan dan format share valid.") if valid else (False, "Tanda tangan digital share tidak valid.")
    except Exception as exc:  # noqa: BLE001
        return False, f"Paket share rusak/tidak valid: {exc}"


def share_path(batch_id: str, index: int) -> Path:
    if not 1 <= index <= TOTAL_SHARES:
        raise ValueError("Indeks kustodian harus berada pada 1..3.")
    return db.share_dir(index) / f"{batch_id}.share.json"


def save_share_packages(batch_id: str, packages: list[dict]) -> None:
    written: list[Path] = []
    try:
        for package in packages:
            idx = int(package["custodian_index"])
            if package["batch_id"] != batch_id:
                raise ValueError("Batch ID paket share tidak konsisten.")
            path = share_path(batch_id, idx)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(package, indent=2, ensure_ascii=False), encoding="utf-8")
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            written.append(path)
    except Exception:
        for path in written:
            path.unlink(missing_ok=True)
        raise


def delete_share_packages(batch_id: str) -> None:
    for idx in range(1, TOTAL_SHARES + 1):
        share_path(batch_id, idx).unlink(missing_ok=True)


def load_share_packages(batch_id: str, indices: Iterable[int] = (1, 2, 3),
                        skip_invalid: bool = True) -> tuple[list[dict], list[dict]]:
    valid, status = [], []
    seen = set()
    for idx in indices:
        path = share_path(batch_id, int(idx))
        if not path.exists():
            status.append({"Kustodian": idx, "Lokasi": str(path.parent), "Status": "TIDAK DITEMUKAN", "Valid": False})
            continue
        try:
            package = json.loads(path.read_text(encoding="utf-8"))
            ok, message = verify_share_package(package, expected_batch_id=batch_id)
            if not ok:
                raise VaultCryptoError(message)
            share = sharing.decode_share(package["share"])
            if share["x"] in seen:
                raise VaultCryptoError("Indeks share duplikat.")
            seen.add(share["x"])
            valid.append(package)
            status.append({"Kustodian": idx, "Lokasi": str(path.parent), "Status": "VALID", "Valid": True})
        except Exception as exc:  # noqa: BLE001
            status.append({"Kustodian": idx, "Lokasi": str(path.parent), "Status": str(exc), "Valid": False})
            if not skip_invalid:
                raise VaultCryptoError(f"Share kustodian {idx} tidak valid: {exc}") from exc
    return valid, status


def recover_batch_key(batch_id: str, indices: Iterable[int] = (1, 2, 3),
                      skip_invalid: bool = True) -> tuple[bytes, list[dict]]:
    packages, status = load_share_packages(batch_id, indices, skip_invalid=skip_invalid)
    if len(packages) < THRESHOLD:
        raise VaultCryptoError(f"Share valid tidak cukup: tersedia {len(packages)}, diperlukan {THRESHOLD} dari {TOTAL_SHARES}.")
    decoded = [sharing.decode_share(p["share"]) for p in packages]
    try:
        key = sharing.combine(decoded)
    except sharing.ShareError as exc:
        raise VaultCryptoError(f"Rekonstruksi kunci vault gagal: {exc}") from exc
    if len(key) != 32:
        raise VaultCryptoError("Hasil rekonstruksi bukan kunci AES-256.")
    return key, status


def get_share_status(batch_id: str) -> list[dict]:
    _packages, statuses = load_share_packages(batch_id, range(1, TOTAL_SHARES + 1), skip_invalid=True)
    return statuses


def export_share_package(batch_id: str, index: int) -> bytes:
    path = share_path(batch_id, index)
    if not path.exists():
        raise FileNotFoundError(f"Paket share kustodian {index} tidak ditemukan.")
    package = json.loads(path.read_text(encoding="utf-8"))
    ok, message = verify_share_package(package, batch_id)
    if not ok:
        raise VaultCryptoError(message)
    return json.dumps(package, indent=2, ensure_ascii=False).encode("utf-8")


def read_plaintext(batch_id: str, evidence_id: str, stored_bytes: bytes, key: bytes | None = None) -> bytes:
    if key is None:
        key, _ = recover_batch_key(batch_id)
    return decrypt_bytes(stored_bytes, key, batch_id, evidence_id)


def install_share_package(batch_id: str, index: int, raw: bytes) -> dict:
    """Validasi paket share hasil ekspor sebelum memasangnya ke direktori kustodian."""
    try:
        package = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise VaultCryptoError(f"File paket share bukan JSON valid: {exc}") from exc
    if int(package.get("custodian_index", -1)) != int(index):
        raise VaultCryptoError("Indeks kustodian paket tidak sesuai dengan lokasi tujuan.")
    ok, message = verify_share_package(package, expected_batch_id=batch_id)
    if not ok:
        raise VaultCryptoError(message)
    path = share_path(batch_id, index)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(package, indent=2, ensure_ascii=False), encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return {"path": str(path), "message": message}
