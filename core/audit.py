"""Audit terverifikasi: batch bukti (tanda tangan + Merkle Root + isi berkas) dan rantai log."""
from __future__ import annotations

import json

from . import db, merkle, signer, vault_crypto
from .hashing import canonical, sha3_hex

GENESIS = "0" * 64


# ------------------------------------------------------------ payload kanonik
def batch_payload(row) -> bytes:
    """Data yang ditandatangani untuk satu batch. Dibangun ulang dari basis data saat verifikasi."""
    return canonical(
        {
            "v": 1,
            "batch_id": row["id"],
            "case_id": row["case_id"],
            "officer_id": row["officer_id"],
            "created_at": row["created_at"],
            "algorithm": row["algorithm"],
            "manifest": json.loads(row["manifest"]),
            "merkle_root": row["merkle_root"],
        }
    )


def entry_fields(row) -> dict:
    return {
        "evidence_id": row["evidence_id"],
        "action": row["action"],
        "from_officer": row["from_officer"],
        "to_officer": row["to_officer"],
        "note": row["note"],
        "ts": row["ts"],
        "merkle_root": row["merkle_root"],
        "prev_hash": row["prev_hash"],
        "signer_id": row["signer_id"],
        "algorithm": row["algorithm"],
    }


def compute_entry_hash(fields: dict) -> str:
    return sha3_hex(canonical(fields))


def _officer(c, officer_id):
    return c.execute("SELECT * FROM officers WHERE id=?", (officer_id,)).fetchone()


def verify_batch_signature(c, batch_row) -> tuple[bool, str]:
    off = _officer(c, batch_row["officer_id"])
    if off is None:
        return False, "Petugas penandatangan tidak ditemukan."
    if off["algorithm"] != batch_row["algorithm"]:
        return False, "Algoritma batch tidak sesuai dengan kunci petugas."
    ok = signer.verify(
        batch_row["algorithm"],
        bytes.fromhex(off["public_key"]),
        batch_payload(batch_row),
        bytes.fromhex(batch_row["signature"]),
    )
    return ok, "Tanda tangan valid." if ok else "Tanda tangan TIDAK valid (data batch berubah atau dipalsukan)."


# ------------------------------------------------------------------ batch
def verify_batch(batch_id: str, uploaded: dict[str, bytes] | None = None) -> dict:
    """Verifikasi tanda tangan, manifest, Merkle, baris DB, ciphertext, dan isi plaintext.

    Untuk batch baru, vault menyimpan ciphertext AES-256-GCM. Kunci hanya dapat
    direkonstruksi dari minimal 2 paket share Shamir yang tanda tangannya valid.
    Mode unggahan auditor menerima plaintext pembanding sehingga tidak memerlukan share.
    Batch lama yang tidak memiliki metadata enkripsi tetap didukung.
    """
    with db.connect() as c:
        b = c.execute("SELECT * FROM batches WHERE id=?", (batch_id,)).fetchone()
        if b is None:
            raise KeyError(f"Batch {batch_id} tidak ditemukan.")
        rows = c.execute("SELECT * FROM evidence WHERE batch_id=? ORDER BY idx", (batch_id,)).fetchall()
        sig_ok, sig_msg = verify_batch_signature(c, b)

    manifest = json.loads(b["manifest"])
    manifest_root = merkle.merkle_root([m["sha3"] for m in manifest])
    root_consistent = manifest_root == b["merkle_root"]
    rows_consistent = len(rows) == len(manifest) and all(
        r["filename"] == m["name"] and r["sha3"] == m["sha3"] and r["size"] == m["size"]
        for r, m in zip(rows, manifest)
    )

    encrypted = any(m.get("encryption") == vault_crypto.ENCRYPTION_ALGORITHM for m in manifest)
    dek, share_status, key_error = None, [], None
    if encrypted and uploaded is None:
        try:
            dek, share_status = vault_crypto.recover_batch_key(batch_id)
        except Exception as exc:  # noqa: BLE001
            key_error = str(exc)
            share_status = vault_crypto.get_share_status(batch_id)

    files, extras, cipher_checks = [], [], []
    by_name = {r["filename"]: r for r in rows}
    for i, m in enumerate(manifest):
        data = None
        cipher_ok = None
        if uploaded is not None:
            # Auditor mengunggah file bukti asli (plaintext), bukan ciphertext vault.
            data = uploaded.get(m["name"])
        else:
            r = by_name.get(m["name"])
            if r is not None:
                p = db.data_dir() / r["vault_path"]
                stored = p.read_bytes() if p.exists() else None
                if stored is not None and m.get("encryption") == vault_crypto.ENCRYPTION_ALGORITHM:
                    cipher_ok = sha3_hex(stored) == m.get("cipher_sha3")
                    cipher_checks.append({"idx": i, "name": m["name"], "ok": cipher_ok})
                    if cipher_ok and dek is not None:
                        try:
                            data = vault_crypto.decrypt_bytes(stored, dek, batch_id, r["id"])
                        except Exception:
                            data = None
                elif stored is not None:
                    data = stored
        if data is None:
            if uploaded is None and m.get("encryption") == vault_crypto.ENCRYPTION_ALGORITHM and dek is None:
                status = "TERKUNCI"
            elif uploaded is None and m.get("encryption") == vault_crypto.ENCRYPTION_ALGORITHM and cipher_ok is False:
                status = "BERUBAH"
            elif uploaded is None and m.get("encryption") == vault_crypto.ENCRYPTION_ALGORITHM and cipher_ok is True:
                status = "DEKRIPSI GAGAL"
            else:
                status = "HILANG"
            files.append({"idx": i, "name": m["name"], "expected": m["sha3"], "actual": None, "status": status})
        else:
            h = sha3_hex(data)
            files.append({"idx": i, "name": m["name"], "expected": m["sha3"], "actual": h,
                          "status": "UTUH" if h == m["sha3"] else "BERUBAH"})

    if uploaded is not None:
        known = {m["name"] for m in manifest}
        extras = sorted(n for n in uploaded if n not in known)

    all_present = all(f["actual"] is not None for f in files)
    actual_root = merkle.merkle_root([f["actual"] for f in files]) if all_present else None
    files_ok = all(f["status"] == "UTUH" for f in files) and not extras
    bad_idx = [f["idx"] for f in files if f["status"] != "UTUH"]
    key_ok = (not encrypted) or (uploaded is not None) or (dek is not None)
    cipher_ok_all = all(x["ok"] for x in cipher_checks)
    passed = bool(sig_ok and root_consistent and rows_consistent and files_ok
                  and actual_root == b["merkle_root"] and key_ok and cipher_ok_all)
    return {
        "batch_id": batch_id,
        "source": "Unggahan auditor" if uploaded is not None else "Vault internal",
        "signature_ok": sig_ok,
        "signature_msg": sig_msg,
        "root_consistent": root_consistent,
        "rows_consistent": rows_consistent,
        "key_recovery_ok": key_ok,
        "key_recovery_msg": key_error or ("Kunci vault berhasil direkonstruksi." if encrypted and uploaded is None else "Tidak diperlukan / menggunakan pembanding plaintext."),
        "share_status": share_status,
        "cipher_checks": cipher_checks,
        "cipher_integrity_ok": cipher_ok_all,
        "stored_root": b["merkle_root"],
        "manifest_root": manifest_root,
        "actual_root": actual_root,
        "files": files,
        "extras": extras,
        "bad_indices": bad_idx,
        "passed": passed,
    }


# ------------------------------------------------------------------ rantai log
def verify_chain() -> dict:
    """Periksa seluruh rantai log: tautan hash, hash entri, dan tanda tangan tiap entri."""
    entries, prev, first_bad = [], GENESIS, None
    with db.connect() as c:
        rows = c.execute("SELECT * FROM custody_log ORDER BY seq").fetchall()
        officers = {o["id"]: o for o in c.execute("SELECT * FROM officers").fetchall()}
    for r in rows:
        link_ok = r["prev_hash"] == prev
        hash_ok = compute_entry_hash(entry_fields(r)) == r["entry_hash"]
        off = officers.get(r["signer_id"])
        sig_ok = bool(
            off is not None
            and off["algorithm"] == r["algorithm"]
            and signer.verify(
                r["algorithm"], bytes.fromhex(off["public_key"]),
                bytes.fromhex(r["entry_hash"]), bytes.fromhex(r["signature"]),
            )
        )
        ok = link_ok and hash_ok and sig_ok
        if not ok and first_bad is None:
            first_bad = r["seq"]
        entries.append({"seq": r["seq"], "evidence_id": r["evidence_id"], "link_ok": link_ok,
                        "hash_ok": hash_ok, "sig_ok": sig_ok, "ok": ok})
        prev = r["entry_hash"]
    return {
        "ok": first_bad is None,
        "count": len(rows),
        "head": prev,
        "first_bad_seq": first_bad,
        "entries": entries,
    }


def verify_all() -> dict:
    with db.connect() as c:
        ids = [r["id"] for r in c.execute("SELECT id FROM batches ORDER BY created_at").fetchall()]
    batches = [verify_batch(i) for i in ids]
    chain = verify_chain()
    return {"batches": batches, "chain": chain,
            "passed": chain["ok"] and all(b["passed"] for b in batches)}
