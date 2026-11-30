"""Penyimpanan: SQLite (metadata), vault (salinan berkas), keystore (kunci privat terenkripsi).

Lokasi data dapat diubah dengan variabel lingkungan CAPSTONE_DATA (default: ./data).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken


_PROJECT_ROOT = Path(__file__).resolve().parent.parent


def data_dir() -> Path:
    override = os.environ.get("CAPSTONE_DATA")
    return Path(override) if override else _PROJECT_ROOT / "data"


def db_path() -> Path:
    return data_dir() / "capstone.db"


def vault_dir() -> Path:
    return data_dir() / "vault"


def keys_dir() -> Path:
    return data_dir() / "keys"


def backup_dir() -> Path:
    return data_dir() / "backup"


def share_dir(index: int) -> Path:
    """Direktori kustodian; dapat diarahkan ke disk/perangkat terpisah via environment."""
    if index not in (1, 2, 3):
        raise ValueError("Indeks kustodian harus 1, 2, atau 3.")
    override = os.environ.get(f"JEJAKBUKTI_SHARE{index}_DIR")
    return Path(override).expanduser() if override else data_dir() / "share_vault" / f"custodian_{index}"


def checkpoint_dir() -> Path:
    return data_dir() / "checkpoints"


SCHEMA = """
CREATE TABLE IF NOT EXISTS officers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    public_key TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS batches (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    description TEXT,
    created_at TEXT NOT NULL,
    officer_id TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    manifest TEXT NOT NULL,
    merkle_root TEXT NOT NULL,
    signature TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY,
    batch_id TEXT NOT NULL,
    idx INTEGER NOT NULL,
    filename TEXT NOT NULL,
    size INTEGER NOT NULL,
    sha3 TEXT NOT NULL,
    vault_path TEXT NOT NULL,
    uploaded_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS custody_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL,
    action TEXT NOT NULL,
    from_officer TEXT NOT NULL,
    to_officer TEXT NOT NULL,
    note TEXT,
    ts TEXT NOT NULL,
    merkle_root TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    signer_id TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    signature TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS checkpoints (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    signer_id TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    event_count INTEGER NOT NULL,
    head_hash TEXT NOT NULL,
    merkle_root TEXT NOT NULL,
    signature TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS seals (
    id TEXT PRIMARY KEY,
    batch_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    officer_id TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    k INTEGER NOT NULL,
    n INTEGER NOT NULL,
    merkle_root TEXT NOT NULL,
    commitments TEXT NOT NULL,
    key_check TEXT NOT NULL,
    cipher_sha3 TEXT NOT NULL,
    signature TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS handover_requests (
    id TEXT PRIMARY KEY,
    evidence_id TEXT NOT NULL,
    from_officer TEXT NOT NULL,
    to_officer TEXT NOT NULL,
    note TEXT,
    status TEXT NOT NULL,
    decision_note TEXT,
    created_at TEXT NOT NULL,
    decided_at TEXT
);
"""


def init() -> None:
    for d in (data_dir(), vault_dir(), keys_dir(), backup_dir(), share_dir(1), share_dir(2), share_dir(3), checkpoint_dir()):
        d.mkdir(parents=True, exist_ok=True)
    with connect() as c:
        c.executescript(SCHEMA)


@contextmanager
def connect():
    conn = sqlite3.connect(db_path())
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# ---------------------------------------------------------------- keystore
class WrongPassword(Exception):
    pass


def _derive(password: str, salt: bytes) -> bytes:
    raw = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return base64.urlsafe_b64encode(raw)


def save_secret_key(officer_id: str, secret_key: bytes, password: str) -> None:
    """Simpan kunci privat terenkripsi (scrypt + Fernet) di berkas terpisah dari basis data."""
    salt = os.urandom(16)
    token = Fernet(_derive(password, salt)).encrypt(secret_key)
    blob = {"salt": salt.hex(), "token": token.decode()}
    path = keys_dir() / f"{officer_id}.key"
    path.write_text(json.dumps(blob))
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def load_secret_key(officer_id: str, password: str) -> bytes:
    path = keys_dir() / f"{officer_id}.key"
    if not path.exists():
        raise WrongPassword("Berkas kunci petugas tidak ditemukan.")
    blob = json.loads(path.read_text())
    try:
        return Fernet(_derive(password, bytes.fromhex(blob["salt"]))).decrypt(blob["token"].encode())
    except InvalidToken as e:
        raise WrongPassword("Kata sandi salah.") from e
