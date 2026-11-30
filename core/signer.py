"""Lapisan tanda tangan digital.

Utama   : ML-DSA (FIPS 204) lewat liboqs-python  -> pascakuantum.
Cadangan: ECDSA P-256 (pustaka `cryptography`)    -> KLASIK, bukan pascakuantum.

Mode cadangan hanya agar aplikasi tetap bisa dijalankan saat liboqs belum terpasang
(misalnya saat mengembangkan UI). Antarmuka akan menampilkan peringatan jika
algoritma yang dipakai bukan pascakuantum.
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

_venv_bin = Path(sys.executable).resolve().parent
if (_venv_bin / "oqs.dll").exists():
    os.environ["PATH"] = str(_venv_bin) + os.pathsep + os.environ.get("PATH", "")
    if hasattr(os, "add_dll_directory"):
        os.add_dll_directory(str(_venv_bin))

try:  # liboqs-python bersifat opsional saat pengembangan
    import oqs  # type: ignore

    _HAS_OQS = True
except Exception:  # ImportError, atau liboqs C belum terpasang
    oqs = None
    _HAS_OQS = False

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

PQ_ALGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
LEGACY_PQ_NAMES = {"ML-DSA-44": "Dilithium2", "ML-DSA-65": "Dilithium3", "ML-DSA-87": "Dilithium5"}
CLASSIC_ALG = "ECDSA-P256"


def _oqs_name(alg: str) -> str | None:
    """Nama mekanisme yang benar-benar aktif di liboqs (versi lama memakai nama Dilithium)."""
    if not _HAS_OQS:
        return None
    try:
        enabled = set(oqs.get_enabled_sig_mechanisms())
    except Exception:
        return None
    if alg in enabled:
        return alg
    legacy = LEGACY_PQ_NAMES.get(alg)
    return legacy if legacy in enabled else None


def pq_available() -> bool:
    return any(_oqs_name(a) for a in PQ_ALGS)


def available_algorithms() -> list[str]:
    algs = [a for a in PQ_ALGS if _oqs_name(a)]
    return algs + [CLASSIC_ALG]


def default_algorithm() -> str:
    return "ML-DSA-65" if _oqs_name("ML-DSA-65") else (
        next((a for a in PQ_ALGS if _oqs_name(a)), CLASSIC_ALG)
    )


def is_pq(alg: str) -> bool:
    return alg in PQ_ALGS


def generate_keypair(alg: str) -> tuple[bytes, bytes]:
    """Kembalikan (kunci_publik, kunci_privat) dalam bytes."""
    if alg == CLASSIC_ALG:
        priv = ec.generate_private_key(ec.SECP256R1())
        sk = priv.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        pk = priv.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        return pk, sk
    name = _oqs_name(alg)
    if not name:
        raise RuntimeError(f"Algoritma {alg} tidak tersedia. Pasang liboqs-python atau pilih {CLASSIC_ALG}.")
    with oqs.Signature(name) as s:
        pk = s.generate_keypair()
        sk = s.export_secret_key()
    return pk, sk


def sign(alg: str, secret_key: bytes, message: bytes) -> bytes:
    if alg == CLASSIC_ALG:
        priv = serialization.load_der_private_key(secret_key, password=None)
        return priv.sign(message, ec.ECDSA(hashes.SHA256()))
    name = _oqs_name(alg)
    if not name:
        raise RuntimeError(f"Algoritma {alg} tidak tersedia.")
    with oqs.Signature(name, secret_key=secret_key) as s:
        return s.sign(message)


def verify(alg: str, public_key: bytes, message: bytes, signature: bytes) -> bool:
    try:
        if alg == CLASSIC_ALG:
            pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_key)
            pub.verify(signature, message, ec.ECDSA(hashes.SHA256()))
            return True
        name = _oqs_name(alg)
        if not name:
            return False
        with oqs.Signature(name) as v:
            return bool(v.verify(message, signature, public_key))
    except (InvalidSignature, ValueError, TypeError):
        return False
    except Exception:
        return False


def benchmark(alg: str, rounds: int = 30, message: bytes = b"x" * 256) -> dict:
    """Ukur ukuran kunci/tanda tangan dan waktu rata-rata (ms)."""
    t0 = time.perf_counter()
    pk, sk = generate_keypair(alg)
    t_keygen = (time.perf_counter() - t0) * 1000
    sig = sign(alg, sk, message)
    t0 = time.perf_counter()
    for _ in range(rounds):
        sig = sign(alg, sk, message)
    t_sign = (time.perf_counter() - t0) * 1000 / rounds
    t0 = time.perf_counter()
    ok = True
    for _ in range(rounds):
        ok &= verify(alg, pk, message, sig)
    t_verify = (time.perf_counter() - t0) * 1000 / rounds
    return {
        "Algoritma": alg,
        "Pascakuantum": "Ya" if is_pq(alg) else "Tidak",
        "Kunci publik (B)": len(pk),
        "Kunci privat (B)": len(sk),
        "Tanda tangan (B)": len(sig),
        "Keygen (ms)": round(t_keygen, 3),
        "Sign (ms)": round(t_sign, 3),
        "Verify (ms)": round(t_verify, 3),
        "Verifikasi benar": bool(ok),
    }
