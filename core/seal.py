"""Segel bukti: salinan terenkripsi (AES-256-GCM) dengan kunci yang dibagi Shamir k-dari-n.

Alur:
  create_seal  -> hanya untuk batch yang LULUS audit; salinan berkas dienkripsi; kunci dipecah menjadi n
                  bagian; sistem HANYA menyimpan komitmen (hash) tiap bagian, bukan bagiannya.
  recover      -> kumpulkan >= k bagian valid, pulihkan kunci, dekripsi, cocokkan dengan Merkle Root.
  restore_to_vault -> tulis ulang berkas yang rusak/hilang di vault dari segel (setelah terverifikasi).
Metadata segel ditandatangani (ML-DSA) sehingga k, n, komitmen, dan hash ciphertext tidak dapat diubah diam-diam.
"""
from __future__ import annotations

import io
import json
import os
import uuid
import zipfile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import audit, db, merkle, service, sharing, signer, vault_crypto
from .hashing import canonical, now_iso, sha3_hex

KEY_CHECK_LABEL = b"CAPSTONE-SEAL-KEY-CHECK"


# ------------------------------------------------------------------ helper
def _sealed_dir():
    d = db.data_dir() / "sealed"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _zip(files: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        for name, data in files:
            z.writestr(name, data)
    return buf.getvalue()


def _unzip(data: bytes) -> list[tuple[str, bytes]]:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        return [(i.filename, z.read(i)) for i in z.infolist()]


def zip_bytes(files: list[tuple[str, bytes]]) -> bytes:
    """Untuk tombol unduh hasil pemulihan."""
    return _zip(files)


def _aad(seal_id: str, batch_id: str, root: str) -> bytes:
    return canonical({"seal_id": seal_id, "batch_id": batch_id, "merkle_root": root})


def seal_payload(row) -> bytes:
    commitments = row["commitments"]
    if isinstance(commitments, str):
        commitments = json.loads(commitments)
    return canonical({
        "v": 1, "seal_id": row["id"], "batch_id": row["batch_id"], "created_at": row["created_at"],
        "officer_id": row["officer_id"], "algorithm": row["algorithm"], "k": row["k"], "n": row["n"],
        "merkle_root": row["merkle_root"], "commitments": commitments,
        "key_check": row["key_check"], "cipher_sha3": row["cipher_sha3"],
    })


def _log_batch(c, user, batch_id: str, action: str, note: str, root: str) -> None:
    """Catat tindakan pada tiap bukti di batch tanpa mengubah pemegangnya (to_officer = pemegang saat ini)."""
    evs = c.execute("SELECT id FROM evidence WHERE batch_id=? ORDER BY idx", (batch_id,)).fetchall()
    for e in evs:
        last = c.execute(
            "SELECT to_officer FROM custody_log WHERE evidence_id=? ORDER BY seq DESC LIMIT 1", (e["id"],)
        ).fetchone()
        holder = last["to_officer"] if last else user["id"]
        service._append_log(c, user, e["id"], action, user["id"], holder, note, root)


def _short(s: str, n: int = 26) -> str:
    return s if len(s) <= n else s[:n] + "…"


# ------------------------------------------------------------------ buat segel
def create_seal(user: dict, batch_id: str, k: int, n: int) -> dict:
    service._require_role(user, "ADMIN", "PETUGAS")
    if not 2 <= k <= n <= 10:
        raise service.RuleError("Syarat: 2 ≤ k ≤ n ≤ 10.")
    rep = audit.verify_batch(batch_id)
    if not rep["passed"]:
        raise service.RuleError("Segel hanya dibuat untuk batch yang LULUS audit. Pastikan vault dan share kustodian valid.")

    with db.connect() as c:
        b = c.execute("SELECT * FROM batches WHERE id=?", (batch_id,)).fetchone()
        rows = c.execute("SELECT * FROM evidence WHERE batch_id=? ORDER BY idx", (batch_id,)).fetchall()
    manifest = json.loads(b["manifest"])
    encrypted = any(m.get("encryption") == vault_crypto.ENCRYPTION_ALGORITHM for m in manifest)
    vault_key = None
    if encrypted:
        vault_key, _status = vault_crypto.recover_batch_key(batch_id)
    files = []
    archive_files = []
    vault_cipher_index = []
    for idx, (r, m) in enumerate(zip(rows, manifest), start=1):
        stored = (db.data_dir() / r["vault_path"]).read_bytes()
        if m.get("encryption") == vault_crypto.ENCRYPTION_ALGORITHM:
            plain = vault_crypto.decrypt_bytes(stored, vault_key, batch_id, r["id"])
            # Simpan juga ciphertext asli untuk pemulihan bit-per-bit. Ini
            # menghindari enkripsi ulang dengan nonce AES-GCM yang pernah dipakai.
            cipher_entry = f"__JEJAKBUKTI_CIPHERTEXT__/{idx:06d}.bin"
            archive_files.append((cipher_entry, stored))
            vault_cipher_index.append({
                "filename": r["filename"], "evidence_id": r["id"],
                "entry": cipher_entry, "cipher_sha3": m.get("cipher_sha3"),
            })
        else:
            plain = stored
        files.append((r["filename"], plain))
    archive_files.extend(files)
    if vault_key is not None:
        # DEK vault dan indeks ciphertext dibungkus di dalam ciphertext segel.
        # Backup ini dapat memulihkan vault terenkripsi dan menerbitkan ulang
        # distribusi share vault bila seluruh paket share lokal hilang.
        archive_files.append(("__JEJAKBUKTI_META__/vault_bundle.json", json.dumps({
            "version": 2, "batch_id": batch_id, "algorithm": vault_crypto.ENCRYPTION_ALGORITHM,
            "key_hex": vault_key.hex(), "ciphertexts": vault_cipher_index,
        }, sort_keys=True).encode("utf-8")))

    seal_id = "SEAL-" + uuid.uuid4().hex[:8].upper()
    key, nonce = os.urandom(32), os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, _zip(archive_files), _aad(seal_id, batch_id, b["merkle_root"]))
    blob = nonce + ct
    shares = sharing.split(key, k, n, seal_id)
    row = {
        "id": seal_id, "batch_id": batch_id, "created_at": now_iso(), "officer_id": user["id"],
        "algorithm": user["algorithm"], "k": k, "n": n, "merkle_root": b["merkle_root"],
        "commitments": [sha3_hex(s.encode("utf-8")) for s in shares],
        "key_check": sha3_hex(KEY_CHECK_LABEL + key), "cipher_sha3": sha3_hex(blob),
    }
    sig = signer.sign(user["algorithm"], user["sk"], seal_payload(row))
    (_sealed_dir() / f"{seal_id}.enc").write_bytes(blob)
    with db.connect() as c:
        c.execute(
            "INSERT INTO seals(id,batch_id,created_at,officer_id,algorithm,k,n,merkle_root,commitments,key_check,cipher_sha3,signature)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (seal_id, batch_id, row["created_at"], user["id"], user["algorithm"], k, n, row["merkle_root"],
             json.dumps(row["commitments"]), row["key_check"], row["cipher_sha3"], sig.hex()),
        )
        _log_batch(c, user, batch_id, "SEGEL", f"Segel {seal_id} dibuat (ambang {k} dari {n})", b["merkle_root"])
    return {"seal_id": seal_id, "batch_id": batch_id, "k": k, "n": n, "shares": shares,
            "algorithm": user["algorithm"], "cipher_bytes": len(blob), "vault_key_wrapped": vault_key is not None}


# ------------------------------------------------------------------ kueri & cek
def list_seals() -> list[dict]:
    with db.connect() as c:
        return [dict(r) for r in c.execute("SELECT * FROM seals ORDER BY created_at DESC").fetchall()]


def verify_seal(seal_id: str) -> dict:
    """Verifikasi tanda tangan segel, ciphertext, root, dan tanda tangan batch asal."""
    with db.connect() as c:
        s = c.execute("SELECT * FROM seals WHERE id=?", (seal_id,)).fetchone()
        if s is None:
            raise KeyError(seal_id)
        off = c.execute("SELECT * FROM officers WHERE id=?", (s["officer_id"],)).fetchone()
        b = c.execute("SELECT * FROM batches WHERE id=?", (s["batch_id"],)).fetchone()
        batch_sig_ok, batch_sig_msg = audit.verify_batch_signature(c, b) if b is not None else (False, "Batch asal tidak ditemukan.")
    sig_ok = bool(
        off is not None and off["algorithm"] == s["algorithm"]
        and signer.verify(s["algorithm"], bytes.fromhex(off["public_key"]), seal_payload(s), bytes.fromhex(s["signature"]))
    )
    p = _sealed_dir() / f"{seal_id}.enc"
    cipher_ok = p.exists() and sha3_hex(p.read_bytes()) == s["cipher_sha3"]
    root_match = b is not None and b["merkle_root"] == s["merkle_root"] and batch_sig_ok
    return {"seal_id": seal_id, "signature_ok": sig_ok, "batch_signature_ok": batch_sig_ok,
            "batch_signature_msg": batch_sig_msg, "cipher_ok": cipher_ok, "root_match": root_match,
            "passed": bool(sig_ok and cipher_ok and root_match)}



def check_share(seal_id: str, share_text: str) -> tuple[bool, str]:
    """Periksa satu bagian terhadap komitmen tersimpan (tanpa membuka kunci)."""
    try:
        d = sharing.decode_share(share_text)
    except sharing.ShareError as e:
        return False, str(e)
    with db.connect() as c:
        s = c.execute("SELECT * FROM seals WHERE id=?", (seal_id,)).fetchone()
    if s is None:
        return False, "Segel tidak ditemukan."
    if d["seal_id"] != seal_id:
        return False, "Milik segel lain."
    commitments = json.loads(s["commitments"])
    if d["x"] > len(commitments) or commitments[d["x"] - 1] != sha3_hex(share_text.strip().encode("utf-8")):
        return False, "Tidak cocok dengan komitmen segel (bagian salah atau palsu)."
    return True, f"Valid (bagian #{d['x']})"


# ------------------------------------------------------------------ pulihkan
def recover(seal_id: str, share_texts: list[str]) -> dict:
    """Pulihkan isi segel hanya setelah metadata, tanda tangan, ciphertext, dan root batch valid."""
    verification = verify_seal(seal_id)
    with db.connect() as c:
        s = c.execute("SELECT * FROM seals WHERE id=?", (seal_id,)).fetchone()
    if not verification["passed"]:
        return {"ok": False, "files": [], "share_status": [], "k": s["k"], "valid_count": 0,
                "root_match": False, "vault_key": None,
                "reason": "Segel ditolak sebelum pemulihan: tanda tangan, ciphertext, atau root batch tidak valid."}
    k = s["k"]
    status, valid, seen = [], [], set()
    for t in (x.strip() for x in share_texts):
        if not t:
            continue
        ok, msg = check_share(seal_id, t)
        if not ok:
            status.append({"Bagian": _short(t), "Status": "❌ " + msg})
            continue
        d = sharing.decode_share(t)
        if d["x"] in seen:
            status.append({"Bagian": _short(t), "Status": "⚠️ Duplikat (diabaikan)"})
            continue
        seen.add(d["x"])
        valid.append(d)
        status.append({"Bagian": _short(t), "Status": "✅ " + msg})
    base = {"ok": False, "files": [], "share_status": status, "k": k, "valid_count": len(valid),
            "root_match": False, "vault_key": None, "reason": ""}
    if len(valid) < k:
        base["reason"] = f"Bagian valid belum cukup: {len(valid)} dari minimal {k}."
        return base
    try:
        key = sharing.combine(valid)
    except sharing.ShareError as e:
        base["reason"] = str(e)
        return base
    if sha3_hex(KEY_CHECK_LABEL + key) != s["key_check"]:
        base["reason"] = "Kunci hasil pemulihan tidak cocok dengan segel."
        return base
    p = _sealed_dir() / f"{seal_id}.enc"
    blob = p.read_bytes()
    try:
        plain = AESGCM(key).decrypt(blob[:12], blob[12:], _aad(seal_id, s["batch_id"], s["merkle_root"]))
        archive = _unzip(plain)
    except (InvalidTag, zipfile.BadZipFile):
        base["reason"] = "Dekripsi gagal: berkas segel berubah atau rusak."
        return base
    files, vault_key, vault_bundle, vault_ciphertexts = [], None, None, {}
    for name, data in archive:
        if name == "__JEJAKBUKTI_META__/vault_bundle.json":
            try:
                meta = json.loads(data.decode("utf-8"))
                if meta.get("version") == 2 and meta.get("batch_id") == s["batch_id"]:
                    candidate = bytes.fromhex(meta["key_hex"])
                    if len(candidate) == 32:
                        vault_key = candidate
                        vault_bundle = meta
            except Exception:
                vault_key, vault_bundle = None, None
        elif name.startswith("__JEJAKBUKTI_CIPHERTEXT__/"):
            vault_ciphertexts[name] = data
        elif name.startswith("__JEJAKBUKTI_META__/"):
            # Metadata cadangan selain bundle tidak dianggap sebagai bukti.
            continue
        else:
            files.append((name, data))
    root = merkle.merkle_root([sha3_hex(d) for _, d in files])
    root_match = root == s["merkle_root"]
    if not root_match:
        base["reason"] = "Isi hasil dekripsi tidak cocok dengan Merkle Root bertanda tangan."
        return {**base, "root_match": False}
    base.update(ok=True, files=files, root_match=True, vault_key=vault_key,
                vault_bundle=vault_bundle, vault_ciphertexts=vault_ciphertexts,
                reason="Tanda tangan segel dan batch valid; kunci pulih; isi cocok dengan Merkle Root.")
    return base



def restore_to_vault(user: dict, seal_id: str, share_texts: list[str]) -> dict:
    """Pulihkan berkas vault dengan menyalin ciphertext AES-GCM asli setelah verifikasi."""
    service._require_role(user, "ADMIN", "PETUGAS")
    rec = recover(seal_id, share_texts)
    if not rec["ok"]:
        return {**rec, "restored": False}
    with db.connect() as c:
        s = c.execute("SELECT * FROM seals WHERE id=?", (seal_id,)).fetchone()
        b = c.execute("SELECT * FROM batches WHERE id=?", (s["batch_id"],)).fetchone()
        evidence_rows = {r["filename"]: r for r in c.execute("SELECT * FROM evidence WHERE batch_id=?", (s["batch_id"],)).fetchall()}
    manifest = json.loads(b["manifest"])
    manifest_by_name = {m["name"]: m for m in manifest}
    restored_names = []
    for name, plain in rec["files"]:
        r = evidence_rows.get(name)
        m = manifest_by_name.get(name)
        if r is None or m is None:
            continue
        path = db.data_dir() / r["vault_path"]
        path.parent.mkdir(parents=True, exist_ok=True)
        if m.get("encryption") == vault_crypto.ENCRYPTION_ALGORITHM:
            bundle = rec.get("vault_bundle") or {}
            cipher_items = {item.get("filename"): item for item in bundle.get("ciphertexts", [])}
            item = cipher_items.get(name)
            blob = rec.get("vault_ciphertexts", {}).get(item.get("entry")) if item else None
            if rec.get("vault_key") is None or blob is None:
                return {**rec, "restored": False, "reason": "Segel valid, tetapi bundle kunci/ciphertext vault tidak lengkap; pemulihan dibatalkan."}
            if item.get("evidence_id") != r["id"] or item.get("cipher_sha3") != m.get("cipher_sha3"):
                return {**rec, "restored": False, "reason": f"Indeks ciphertext {name} tidak cocok dengan manifest; pemulihan dibatalkan."}
            if sha3_hex(blob) != m.get("cipher_sha3"):
                return {**rec, "restored": False, "reason": f"Hash ciphertext cadangan {name} tidak cocok; pemulihan dibatalkan."}
            try:
                restored_plain = vault_crypto.decrypt_bytes(blob, rec["vault_key"], s["batch_id"], r["id"])
            except Exception as exc:
                return {**rec, "restored": False, "reason": f"Autentikasi ciphertext cadangan {name} gagal: {exc}"}
            if restored_plain != plain:
                return {**rec, "restored": False, "reason": f"Plaintext dan ciphertext cadangan {name} tidak konsisten; pemulihan dibatalkan."}
            # Kembalikan ciphertext asli yang sudah diverifikasi; tidak membuat
            # nonce AES-GCM baru atau mengulang pasangan key/nonce terdahulu.
            path.write_bytes(blob)
        else:
            path.write_bytes(plain)
        restored_names.append(name)
    if rec.get("vault_key") is not None:
        # Bila share vault lokal hilang, pulihkan distribusi kunci dari DEK yang
        # dibungkus di dalam arsip segel dan terautentikasi AES-GCM.
        packages = vault_crypto.create_share_packages(
            s["batch_id"], rec["vault_key"], user["id"], user["algorithm"], user["sk"]
        )
        vault_crypto.save_share_packages(s["batch_id"], packages)
    with db.connect() as c:
        _log_batch(c, user, s["batch_id"], "PEMULIHAN", f"Vault dipulihkan dari segel {seal_id}", s["merkle_root"])
    report = audit.verify_batch(s["batch_id"])
    return {**rec, "restored": bool(report["passed"]), "restored_names": restored_names, "report": report,
            "reason": "Pemulihan selesai dan audit ulang LULUS." if report["passed"] else "Data ditulis ulang, tetapi audit ulang belum lulus."}

