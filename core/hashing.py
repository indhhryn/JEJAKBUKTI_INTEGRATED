"""Utilitas hash dan serialisasi kanonik."""
import hashlib
import json
from datetime import datetime, timezone


def sha3_hex(data: bytes) -> str:
    """SHA3-256 -> heksadesimal (64 karakter)."""
    return hashlib.sha3_256(data).hexdigest()


def canonical(obj) -> bytes:
    """JSON kanonik (kunci terurut, tanpa spasi) agar hash/tanda tangan deterministik."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def fingerprint(public_key: bytes) -> str:
    """Sidik jari singkat kunci publik untuk ditampilkan."""
    return sha3_hex(public_key)[:16]


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
