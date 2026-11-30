"""Checkpoint Merkle bertanda tangan untuk mengikat kepala audit secara berkala."""
from __future__ import annotations

import json
import uuid

from . import db, merkle, signer
from .hashing import canonical, fingerprint, now_iso, sha3_hex


def _payload(obj: dict) -> bytes:
    return canonical({
        "version": 1,
        "checkpoint_id": obj["checkpoint_id"],
        "created_at": obj["created_at"],
        "signer_id": obj["signer_id"],
        "algorithm": obj["algorithm"],
        "event_count": obj["event_count"],
        "head_hash": obj["head_hash"],
        "merkle_root": obj["merkle_root"],
    })


def create(user: dict) -> dict:
    if user is None or user.get("role") not in ("ADMIN", "PETUGAS"):
        raise PermissionError("Hanya ADMIN/PETUGAS yang dapat menandatangani checkpoint.")
    with db.connect() as c:
        events = [dict(r) for r in c.execute("SELECT seq, entry_hash FROM custody_log ORDER BY seq").fetchall()]
        officer = c.execute("SELECT public_key FROM officers WHERE id=?", (user["id"],)).fetchone()
    if not events:
        raise ValueError("Belum ada entri audit untuk dibuat checkpoint.")
    hashes = [e["entry_hash"] for e in events]
    root = merkle.merkle_root(hashes)
    obj = {
        "checkpoint_id": "CHK-" + uuid.uuid4().hex[:10].upper(),
        "created_at": now_iso(), "signer_id": user["id"], "algorithm": user["algorithm"],
        "event_count": len(events), "head_hash": hashes[-1], "merkle_root": root,
    }
    signature = signer.sign(user["algorithm"], user["sk"], _payload(obj))
    package = {
        **obj, "signature": signature.hex(), "public_key": officer["public_key"],
        "signer_fingerprint": fingerprint(bytes.fromhex(officer["public_key"])),
        "event_hashes": hashes,
    }
    db.checkpoint_dir().mkdir(parents=True, exist_ok=True)
    (db.checkpoint_dir() / f"{obj['checkpoint_id']}.json").write_text(json.dumps(package, indent=2))
    with db.connect() as c:
        c.execute(
            "INSERT INTO checkpoints(id,created_at,signer_id,algorithm,event_count,head_hash,merkle_root,signature)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (obj["checkpoint_id"], obj["created_at"], obj["signer_id"], obj["algorithm"],
             obj["event_count"], obj["head_hash"], obj["merkle_root"], signature.hex()),
        )
    return package


def verify_package(package: dict, trusted_fingerprint: str | None = None) -> dict:
    try:
        required = ("checkpoint_id", "created_at", "signer_id", "algorithm", "event_count",
                    "head_hash", "merkle_root", "signature", "public_key", "signer_fingerprint", "event_hashes")
        if any(k not in package for k in required):
            raise ValueError("Kolom paket checkpoint tidak lengkap.")
        pk = bytes.fromhex(package["public_key"])
        actual_fp = fingerprint(pk)
        fp_ok = actual_fp == package["signer_fingerprint"]
        normalized_trust = trusted_fingerprint.strip() if trusted_fingerprint and trusted_fingerprint.strip() else None
        trusted_ok = normalized_trust is None or actual_fp.lower() == normalized_trust.lower()
        hashes = package["event_hashes"]
        root_ok = len(hashes) == package["event_count"] and bool(hashes)
        if root_ok:
            root_ok = merkle.merkle_root(hashes) == package["merkle_root"] and hashes[-1] == package["head_hash"]
        signature_ok = signer.verify(package["algorithm"], pk, _payload(package), bytes.fromhex(package["signature"]))
        trust_configured = normalized_trust is not None
        return {
            "passed": bool(fp_ok and root_ok and signature_ok and trusted_ok),
            "fingerprint_ok": fp_ok, "trusted_fingerprint_configured": trust_configured,
            "trusted_fingerprint_ok": trusted_ok if trust_configured else None,
            "root_ok": root_ok, "signature_ok": signature_ok,
            "fingerprint": actual_fp,
            "message": (
                "Tanda tangan dan Merkle Root valid; identitas belum dibandingkan dengan fingerprint eksternal."
                if fp_ok and root_ok and signature_ok and not trust_configured else
                "Paket valid dan fingerprint cocok dengan nilai tepercaya."
                if fp_ok and root_ok and signature_ok and trusted_ok else
                "Paket tidak valid atau fingerprint kepercayaan tidak cocok."
            ),
        }
    except Exception as exc:  # noqa: BLE001
        return {"passed": False, "fingerprint_ok": False, "trusted_fingerprint_ok": False,
                "root_ok": False, "signature_ok": False, "fingerprint": None, "message": str(exc)}


def list_all() -> list[dict]:
    with db.connect() as c:
        return [dict(r) for r in c.execute("SELECT * FROM checkpoints ORDER BY created_at DESC").fetchall()]


def load_package(checkpoint_id: str) -> dict:
    path = db.checkpoint_dir() / f"{checkpoint_id}.json"
    if not path.exists():
        raise FileNotFoundError("Paket checkpoint tidak ditemukan di penyimpanan lokal.")
    return json.loads(path.read_text())


def inclusion_proof(package: dict, index: int) -> dict:
    hashes = package["event_hashes"]
    if index < 0 or index >= len(hashes):
        raise IndexError("Indeks peristiwa berada di luar checkpoint.")
    levels = merkle.build_levels(hashes)
    return {
        "checkpoint_id": package["checkpoint_id"], "index": index,
        "event_hash": hashes[index], "merkle_root": package["merkle_root"],
        "path": merkle.get_proof(levels, index),
    }


def verify_inclusion(pkg: dict) -> bool:
    try:
        return merkle.verify_proof(pkg["event_hash"], pkg["path"], pkg["merkle_root"])
    except Exception:
        return False
