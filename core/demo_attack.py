"""Simulasi manipulasi untuk demonstrasi/juri. HANYA untuk demo, bukan bagian sistem produksi.

Setiap serangan mencatat cara pemulihannya di data/backup/undo.json sehingga
restore_all() mengembalikan kondisi semula.
"""
from __future__ import annotations

import base64
import json

from . import db, merkle, vault_crypto
from .hashing import sha3_hex


def _undo_path():
    return db.backup_dir() / "undo.json"


def _load() -> list[dict]:
    p = _undo_path()
    return json.loads(p.read_text()) if p.exists() else []


def _save(items: list[dict]) -> None:
    db.backup_dir().mkdir(parents=True, exist_ok=True)
    _undo_path().write_text(json.dumps(items))


def _push(item: dict) -> None:
    items = _load()
    items.append(item)
    _save(items)


def pending() -> int:
    return len(_load())


def _evidence_row(c, batch_id: str, idx: int):
    r = c.execute("SELECT * FROM evidence WHERE batch_id=? AND idx=?", (batch_id, idx)).fetchone()
    if r is None:
        raise KeyError("Berkas tidak ditemukan.")
    return r


def _snapshot_file(rel: str) -> None:
    p = db.data_dir() / rel
    _push({"type": "file", "path": rel, "data": base64.b64encode(p.read_bytes()).decode() if p.exists() else None})


def _snapshot_row(c, table: str, pk_col: str, pk) -> None:
    r = c.execute(f"SELECT * FROM {table} WHERE {pk_col}=?", (pk,)).fetchone()
    _push({"type": "row", "table": table, "pk_col": pk_col, "pk": pk, "row": dict(r)})


# ------------------------------------------------------------------ serangan
def flip_byte(batch_id: str, idx: int) -> str:
    """Ubah satu byte pada berkas di vault."""
    with db.connect() as c:
        r = _evidence_row(c, batch_id, idx)
    rel = r["vault_path"]
    _snapshot_file(rel)
    p = db.data_dir() / rel
    data = bytearray(p.read_bytes())
    if not data:
        data = bytearray(b"\x00")
    data[len(data) // 2] ^= 0x01
    p.write_bytes(bytes(data))
    return f"Satu byte pada '{r['filename']}' diubah."


def delete_file(batch_id: str, idx: int) -> str:
    with db.connect() as c:
        r = _evidence_row(c, batch_id, idx)
    rel = r["vault_path"]
    _snapshot_file(rel)
    p = db.data_dir() / rel
    if p.exists():
        p.unlink()
    return f"Berkas '{r['filename']}' dihapus dari vault."


def swap_files(batch_id: str, i: int, j: int) -> str:
    """Tukar isi dua berkas di vault (nama tetap)."""
    if i == j:
        raise ValueError("Pilih dua berkas yang berbeda.")
    with db.connect() as c:
        ri, rj = _evidence_row(c, batch_id, i), _evidence_row(c, batch_id, j)
    pi, pj = db.data_dir() / ri["vault_path"], db.data_dir() / rj["vault_path"]
    _snapshot_file(ri["vault_path"])
    _snapshot_file(rj["vault_path"])
    a, b = pi.read_bytes(), pj.read_bytes()
    pi.write_bytes(b)
    pj.write_bytes(a)
    return f"Isi '{ri['filename']}' dan '{rj['filename']}' ditukar."


def change_stored_root(batch_id: str) -> str:
    """Ganti Merkle Root di basis data dengan nilai lain."""
    with db.connect() as c:
        _snapshot_row(c, "batches", "id", batch_id)
        c.execute("UPDATE batches SET merkle_root=? WHERE id=?", (sha3_hex(b"palsu"), batch_id))
    return "Merkle Root tersimpan diganti dengan nilai palsu."


def sophisticated(batch_id: str, idx: int) -> str:
    """Ubah payload, lalu sesuaikan hash/Merkle/cipher metadata di DB.

    Serangan dibuat konsisten pada lapisan data sehingga deteksi utamanya adalah
    tanda tangan batch yang tidak dapat dipalsukan oleh penyerang.
    """
    with db.connect() as c:
        r = _evidence_row(c, batch_id, idx)
        b = c.execute("SELECT * FROM batches WHERE id=?", (batch_id,)).fetchone()
        _snapshot_row(c, "batches", "id", batch_id)
        _snapshot_row(c, "evidence", "id", r["id"])
    _snapshot_file(r["vault_path"])
    p = db.data_dir() / r["vault_path"]
    manifest = json.loads(b["manifest"])
    item = manifest[idx]
    stored = p.read_bytes()
    if item.get("encryption") == vault_crypto.ENCRYPTION_ALGORITHM:
        key, _status = vault_crypto.recover_batch_key(batch_id)
        plain = bytearray(vault_crypto.decrypt_bytes(stored, key, batch_id, r["id"]))
        if not plain:
            plain = bytearray(b"\x00")
        plain[len(plain) // 2] ^= 0x01
        altered = bytes(plain)
        new_blob, nonce = vault_crypto.encrypt_bytes(altered, key, batch_id, r["id"])
        p.write_bytes(new_blob)
        item.update({"sha3": sha3_hex(altered), "size": len(altered),
                     "cipher_sha3": sha3_hex(new_blob), "cipher_size": len(new_blob), "nonce": nonce.hex()})
        new_hash = item["sha3"]
        new_size = len(altered)
    else:
        data = bytearray(stored or b"\x00")
        data[len(data) // 2] ^= 0x01
        altered = bytes(data)
        p.write_bytes(altered)
        new_hash = sha3_hex(altered)
        new_size = len(altered)
        item["sha3"] = new_hash
        item["size"] = new_size
    new_root = merkle.merkle_root([m["sha3"] for m in manifest])
    with db.connect() as c:
        c.execute("UPDATE evidence SET sha3=?, size=? WHERE id=?", (new_hash, new_size, r["id"]))
        c.execute("UPDATE batches SET manifest=?, merkle_root=? WHERE id=?", (json.dumps(manifest), new_root, batch_id))
    return f"Berkas '{r['filename']}' diubah; hash, ciphertext, manifest, dan Merkle Root di database diselaraskan. Tanda tangan batch lama tetap tidak valid."



def edit_log_note(seq: int, new_note: str = "catatan dimanipulasi") -> str:
    with db.connect() as c:
        _snapshot_row(c, "custody_log", "seq", seq)
        c.execute("UPDATE custody_log SET note=? WHERE seq=?", (new_note, seq))
    return f"Catatan pada entri log #{seq} diubah."


def delete_log_entry(seq: int) -> str:
    with db.connect() as c:
        _snapshot_row(c, "custody_log", "seq", seq)
        c.execute("DELETE FROM custody_log WHERE seq=?", (seq,))
    return f"Entri log #{seq} dihapus."


# ------------------------------------------------------------------ pemulihan
def restore_all() -> int:
    items = _load()
    for it in reversed(items):
        if it["type"] == "file":
            p = db.data_dir() / it["path"]
            if it["data"] is None:
                if p.exists():
                    p.unlink()
            else:
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(base64.b64decode(it["data"]))
        elif it["type"] == "row":
            row = it["row"]
            with db.connect() as c:
                exists = c.execute(
                    f"SELECT 1 FROM {it['table']} WHERE {it['pk_col']}=?", (it["pk"],)
                ).fetchone()
                cols = list(row.keys())
                if exists:
                    sets = ",".join(f"{k}=?" for k in cols)
                    c.execute(f"UPDATE {it['table']} SET {sets} WHERE {it['pk_col']}=?", [row[k] for k in cols] + [it["pk"]])
                else:
                    c.execute(
                        f"INSERT INTO {it['table']}({','.join(cols)}) VALUES({','.join('?' * len(cols))})",
                        [row[k] for k in cols],
                    )
    n = len(items)
    _save([])
    return n
