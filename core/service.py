"""Logika bisnis: petugas, pencatatan bukti, serah-terima berantai, Merkle Proof."""
from __future__ import annotations

import json
import os
import re
import uuid

from . import audit, db, merkle, signer, sharing, vault_crypto
from .hashing import canonical, fingerprint, now_iso, sha3_hex

ROLES = ["ADMIN", "PETUGAS", "AUDITOR"]
ACTIONS = ["SERAH_TERIMA", "PEMERIKSAAN", "PENYIMPANAN", "PENGEMBALIAN"]


class AuthError(Exception):
    pass


class RuleError(Exception):
    pass


# ------------------------------------------------------------------ petugas
def register_officer(name: str, role: str, password: str, algorithm: str | None = None) -> str:
    name = name.strip()
    if not name:
        raise RuleError("Nama tidak boleh kosong.")
    if role not in ROLES:
        raise RuleError("Peran tidak valid.")
    if len(password) < 8:
        raise RuleError("Kata sandi minimal 8 karakter.")
    alg = algorithm or signer.default_algorithm()
    if alg not in signer.available_algorithms():
        raise RuleError(f"Algoritma {alg} tidak tersedia di perangkat ini.")
    pk, sk = signer.generate_keypair(alg)
    oid = "OFC-" + uuid.uuid4().hex[:6].upper()
    db.save_secret_key(oid, sk, password)
    with db.connect() as c:
        c.execute(
            "INSERT INTO officers(id,name,role,algorithm,public_key,created_at) VALUES(?,?,?,?,?,?)",
            (oid, name, role, alg, pk.hex(), now_iso()),
        )
    return oid


def list_officers() -> list[dict]:
    with db.connect() as c:
        rows = c.execute("SELECT * FROM officers ORDER BY created_at").fetchall()
    return [
        {**dict(r), "fingerprint": fingerprint(bytes.fromhex(r["public_key"]))} for r in rows
    ]


def login(officer_id: str, password: str) -> dict:
    with db.connect() as c:
        r = c.execute("SELECT * FROM officers WHERE id=?", (officer_id,)).fetchone()
    if r is None:
        raise AuthError("Petugas tidak ditemukan.")
    try:
        sk = db.load_secret_key(officer_id, password)
    except db.WrongPassword as e:
        raise AuthError(str(e)) from e
    return {"id": r["id"], "name": r["name"], "role": r["role"], "algorithm": r["algorithm"], "sk": sk}


# ------------------------------------------------------------------ log berantai
def _append_log(c, user, evidence_id, action, frm, to, note, merkle_root) -> dict:
    last = c.execute("SELECT entry_hash FROM custody_log ORDER BY seq DESC LIMIT 1").fetchone()
    prev = last["entry_hash"] if last else audit.GENESIS
    fields = {
        "evidence_id": evidence_id, "action": action, "from_officer": frm, "to_officer": to,
        "note": note, "ts": now_iso(), "merkle_root": merkle_root, "prev_hash": prev,
        "signer_id": user["id"], "algorithm": user["algorithm"],
    }
    entry_hash = audit.compute_entry_hash(fields)
    sig = signer.sign(user["algorithm"], user["sk"], bytes.fromhex(entry_hash))
    c.execute(
        """INSERT INTO custody_log(evidence_id,action,from_officer,to_officer,note,ts,merkle_root,
           prev_hash,entry_hash,signer_id,algorithm,signature) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
        (evidence_id, action, frm, to, note, fields["ts"], merkle_root, prev, entry_hash,
         user["id"], user["algorithm"], sig.hex()),
    )
    return {**fields, "entry_hash": entry_hash, "signature": sig.hex()}


def _require_role(user, *roles):
    if user is None or user["role"] not in roles:
        raise RuleError(f"Aksi ini hanya untuk peran: {', '.join(roles)}.")


# ------------------------------------------------------------------ batch bukti
def _safe_name(name: str) -> str:
    return re.sub(r"[^\w.\- ]", "_", name.replace("\\", "/").split("/")[-1]) or "berkas"


def register_batch(user: dict, files: list[tuple[str, bytes]], case_id: str, description: str = "") -> dict:
    """Enkripsi bukti AES-256-GCM, bagi DEK dengan Shamir 2-dari-3,
    tanda tangani tiap paket share, lalu tanda tangani manifest/Merkle Root.
    """
    _require_role(user, "ADMIN", "PETUGAS")
    case_id = case_id.strip()
    if not case_id:
        raise RuleError("Nomor/ID kasus wajib diisi.")
    if not files:
        raise RuleError("Pilih minimal satu berkas.")
    names = [_safe_name(n) for n, _ in files]
    if len(set(names)) != len(names):
        raise RuleError("Nama berkas dalam satu batch harus unik.")
    if any(not isinstance(data, bytes) for _, data in files):
        raise RuleError("Setiap isi bukti harus berupa bytes.")

    batch_id = "BATCH-" + uuid.uuid4().hex[:8].upper()
    created = now_iso()
    dek = os.urandom(32)
    share_packages = vault_crypto.create_share_packages(
        batch_id, dek, user["id"], user["algorithm"], user["sk"],
        threshold=vault_crypto.THRESHOLD, total=vault_crypto.TOTAL_SHARES,
    )
    manifest, encrypted_files, ev_ids = [], [], []
    used_nonces = set()
    for i, ((_, data), name) in enumerate(zip(files, names)):
        ev_id = f"{batch_id}-{i + 1:03d}"
        # AES-GCM mensyaratkan nonce unik untuk setiap enkripsi dengan DEK yang sama.
        nonce = os.urandom(12)
        while nonce in used_nonces:
            nonce = os.urandom(12)
        used_nonces.add(nonce)
        blob, nonce = vault_crypto.encrypt_bytes(data, dek, batch_id, ev_id, nonce=nonce)
        manifest.append({
            "name": name,
            "sha3": sha3_hex(data),
            "size": len(data),
            "encryption": vault_crypto.ENCRYPTION_ALGORITHM,
            "cipher_sha3": sha3_hex(blob),
            "cipher_size": len(blob),
            "nonce": nonce.hex(),
        })
        encrypted_files.append((ev_id, name, data, blob))
        ev_ids.append(ev_id)

    levels = merkle.build_levels([m["sha3"] for m in manifest])
    root = levels[-1][0]
    row = {
        "id": batch_id, "case_id": case_id, "officer_id": user["id"], "created_at": created,
        "algorithm": user["algorithm"], "manifest": json.dumps(manifest), "merkle_root": root,
    }
    sig = signer.sign(user["algorithm"], user["sk"], audit.batch_payload(row))

    bdir = db.vault_dir() / batch_id
    bdir.mkdir(parents=True, exist_ok=True)
    written_files = []
    shares_written = False
    try:
        rel_paths = []
        for i, (ev_id, name, data, blob) in enumerate(encrypted_files):
            rel = f"vault/{batch_id}/{i + 1:03d}_{name}.jbe"
            path = db.data_dir() / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(blob)
            written_files.append(path)
            rel_paths.append(rel)
        vault_crypto.save_share_packages(batch_id, share_packages)
        shares_written = True
        with db.connect() as c:
            c.execute(
                "INSERT INTO batches(id,case_id,description,created_at,officer_id,algorithm,manifest,merkle_root,signature)"
                " VALUES(?,?,?,?,?,?,?,?,?)",
                (batch_id, case_id, description.strip(), created, user["id"], user["algorithm"],
                 row["manifest"], root, sig.hex()),
            )
            for i, (ev_id, name, data, blob) in enumerate(encrypted_files):
                c.execute(
                    "INSERT INTO evidence(id,batch_id,idx,filename,size,sha3,vault_path,uploaded_at) VALUES(?,?,?,?,?,?,?,?)",
                    (ev_id, batch_id, i, name, len(data), sha3_hex(data), rel_paths[i], created),
                )
                _append_log(c, user, ev_id, "REGISTRASI", user["id"], user["id"],
                            f"Bukti dienkripsi AES-256-GCM dan diregistrasi pada kasus {case_id}; kunci dibagi Shamir 2-dari-3", root)
    except Exception:
        import shutil
        shutil.rmtree(bdir, ignore_errors=True)
        for path in written_files:
            path.unlink(missing_ok=True)
        if shares_written:
            vault_crypto.delete_share_packages(batch_id)
        raise

    return {
        "batch_id": batch_id, "merkle_root": root, "manifest": manifest, "levels": levels,
        "signature": sig.hex(), "evidence_ids": ev_ids, "algorithm": user["algorithm"],
        "encryption": vault_crypto.ENCRYPTION_ALGORITHM,
        "secret_sharing": f"Shamir {vault_crypto.THRESHOLD}-of-{vault_crypto.TOTAL_SHARES}",
        "share_packages": share_packages,
        "custodian_status": vault_crypto.get_share_status(batch_id),
    }


# ------------------------------------------------------------------ kueri
def list_batches() -> list[dict]:
    with db.connect() as c:
        return [dict(r) for r in c.execute("SELECT * FROM batches ORDER BY created_at DESC").fetchall()]


def get_batch(batch_id: str) -> dict:
    with db.connect() as c:
        r = c.execute("SELECT * FROM batches WHERE id=?", (batch_id,)).fetchone()
    if r is None:
        raise KeyError(batch_id)
    d = dict(r)
    d["manifest"] = json.loads(d["manifest"])
    return d


def list_evidence() -> list[dict]:
    with db.connect() as c:
        rows = c.execute(
            "SELECT e.*, b.case_id FROM evidence e JOIN batches b ON b.id=e.batch_id ORDER BY e.uploaded_at DESC, e.idx"
        ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["holder"] = current_holder(r["id"])
        out.append(d)
    return out


def history(evidence_id: str) -> list[dict]:
    with db.connect() as c:
        rows = c.execute("SELECT * FROM custody_log WHERE evidence_id=? ORDER BY seq", (evidence_id,)).fetchall()
    return [dict(r) for r in rows]


def current_holder(evidence_id: str) -> str | None:
    with db.connect() as c:
        r = c.execute(
            "SELECT to_officer FROM custody_log WHERE evidence_id=? ORDER BY seq DESC LIMIT 1", (evidence_id,)
        ).fetchone()
    return r["to_officer"] if r else None


def officer_name(officer_id: str) -> str:
    with db.connect() as c:
        r = c.execute("SELECT name FROM officers WHERE id=?", (officer_id,)).fetchone()
    return r["name"] if r else officer_id


def stats() -> dict:
    with db.connect() as c:
        q = lambda t: c.execute(f"SELECT COUNT(*) n FROM {t}").fetchone()["n"]  # noqa: E731
        return {"officers": q("officers"), "batches": q("batches"), "evidence": q("evidence"), "log": q("custody_log")}


# ------------------------------------------------------------------ serah-terima
def handover(user: dict, evidence_id: str, action: str, to_officer: str | None, note: str = "") -> dict:
    """Catat serah-terima/tindakan. Hanya pemegang saat ini yang boleh mencatat."""
    _require_role(user, "ADMIN", "PETUGAS")
    if action not in ACTIONS:
        raise RuleError("Jenis tindakan tidak valid.")
    holder = current_holder(evidence_id)
    if holder is None:
        raise RuleError("Bukti tidak ditemukan.")
    if holder != user["id"]:
        raise RuleError(f"Hanya pemegang bukti saat ini ({officer_name(holder)}) yang dapat mencatat tindakan ini.")
    if action == "SERAH_TERIMA":
        if not to_officer or to_officer == user["id"]:
            raise RuleError("Pilih petugas penerima yang berbeda dari pemegang saat ini.")
        with db.connect() as c:
            dest = c.execute("SELECT role FROM officers WHERE id=?", (to_officer,)).fetchone()
        if dest is None or dest["role"] == "AUDITOR":
            raise RuleError("Penerima harus petugas/admin yang terdaftar.")
        to = to_officer
    else:
        to = user["id"]

    with db.connect() as c:
        ev = c.execute("SELECT * FROM evidence WHERE id=?", (evidence_id,)).fetchone()
        batch = c.execute("SELECT * FROM batches WHERE id=?", (ev["batch_id"],)).fetchone()
        root = batch["merkle_root"]

    # cek integritas otomatis sebelum dicatat; hasilnya ikut ditandatangani dalam catatan
    rep = audit.verify_batch(ev["batch_id"])
    status = "LULUS" if rep["passed"] else "GAGAL"
    full_note = (note.strip() + " " if note.strip() else "") + f"[cek integritas batch: {status}]"
    with db.connect() as c:
        entry = _append_log(c, user, evidence_id, action, user["id"], to, full_note, root)
    return {"entry": entry, "integrity": status}


def list_handover_requests(evidence_id: str | None = None) -> list[dict]:
    with db.connect() as c:
        if evidence_id:
            rows = c.execute(
                "SELECT * FROM handover_requests WHERE evidence_id=? ORDER BY created_at DESC",
                (evidence_id,),
            ).fetchall()
        else:
            rows = c.execute("SELECT * FROM handover_requests ORDER BY created_at DESC").fetchall()
    return [dict(r) for r in rows]


def initiate_handover(user: dict, evidence_id: str, to_officer: str, note: str = "") -> dict:
    """Tahap 1 serah-terima: buat permintaan PENDING; current_holder tetap pengirim."""
    _require_role(user, "ADMIN", "PETUGAS")
    holder = current_holder(evidence_id)
    if holder is None:
        raise RuleError("Bukti tidak ditemukan.")
    if holder != user["id"]:
        raise RuleError(f"Hanya pemegang bukti saat ini ({officer_name(holder)}) yang dapat mengajukan serah-terima.")
    if not to_officer or to_officer == user["id"]:
        raise RuleError("Pilih petugas penerima yang berbeda.")
    with db.connect() as c:
        target = c.execute("SELECT role FROM officers WHERE id=?", (to_officer,)).fetchone()
        if target is None or target["role"] == "AUDITOR":
            raise RuleError("Penerima harus petugas/admin aktif.")
        pending = c.execute(
            "SELECT id FROM handover_requests WHERE evidence_id=? AND status='PENDING'",
            (evidence_id,),
        ).fetchone()
        if pending is not None:
            raise RuleError("Masih ada permintaan serah-terima PENDING untuk bukti ini.")
        ev = c.execute("SELECT merkle_root FROM evidence e JOIN batches b ON e.batch_id=b.id WHERE e.id=?", (evidence_id,)).fetchone()
        req_id = "HND-" + uuid.uuid4().hex[:8].upper()
        created = now_iso()
        c.execute(
            "INSERT INTO handover_requests(id,evidence_id,from_officer,to_officer,note,status,decision_note,created_at,decided_at)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (req_id, evidence_id, user["id"], to_officer, note.strip(), "PENDING", None, created, None),
        )
        log_res = _append_log(
            c, user, evidence_id, "SERAH_TERIMA_AJUKAN", user["id"], user["id"],
            f"Pengajuan serah-terima {req_id} ke {officer_name(to_officer)}: {note.strip()}", ev["merkle_root"],
        )
    return {"request_id": req_id, "status": "PENDING", "seq": log_res.get("seq"), "entry_hash": log_res["entry_hash"]}


def accept_handover(user: dict, request_id: str, note: str = "") -> dict:
    """Tahap 2a serah-terima: penerima menyetujui; current_holder berpindah ke penerima."""
    _require_role(user, "ADMIN", "PETUGAS")
    with db.connect() as c:
        req = c.execute("SELECT * FROM handover_requests WHERE id=?", (request_id,)).fetchone()
        if req is None:
            raise RuleError("Permintaan serah-terima tidak ditemukan.")
        if req["status"] != "PENDING":
            raise RuleError(f"Permintaan sudah diproses ({req['status']}).")
        if req["to_officer"] != user["id"]:
            raise RuleError("Hanya petugas penerima yang dituju yang dapat menerima permintaan ini.")
        ev = c.execute("SELECT merkle_root FROM evidence e JOIN batches b ON e.batch_id=b.id WHERE e.id=?", (req["evidence_id"],)).fetchone()
        decided = now_iso()
        c.execute(
            "UPDATE handover_requests SET status='ACCEPTED', decision_note=?, decided_at=? WHERE id=?",
            (note.strip(), decided, request_id),
        )
        log_res = _append_log(
            c, user, req["evidence_id"], "SERAH_TERIMA_TERIMA", req["from_officer"], user["id"],
            f"Serah-terima {request_id} diterima: {note.strip()}", ev["merkle_root"],
        )
    return {"request_id": request_id, "status": "ACCEPTED", "seq": log_res.get("seq"), "entry_hash": log_res["entry_hash"]}


def reject_handover(user: dict, request_id: str, reason: str) -> dict:
    """Tahap 2b serah-terima: penerima menolak; alasan dicatat dan current_holder tetap pengirim."""
    _require_role(user, "ADMIN", "PETUGAS")
    reason = (reason or "").strip()
    if not reason:
        raise RuleError("Alasan penolakan wajib diisi.")
    with db.connect() as c:
        req = c.execute("SELECT * FROM handover_requests WHERE id=?", (request_id,)).fetchone()
        if req is None:
            raise RuleError("Permintaan serah-terima tidak ditemukan.")
        if req["status"] != "PENDING":
            raise RuleError(f"Permintaan sudah diproses ({req['status']}).")
        if req["to_officer"] != user["id"]:
            raise RuleError("Hanya petugas penerima yang dituju yang dapat menolak permintaan ini.")
        ev = c.execute("SELECT merkle_root FROM evidence e JOIN batches b ON e.batch_id=b.id WHERE e.id=?", (req["evidence_id"],)).fetchone()
        decided = now_iso()
        c.execute(
            "UPDATE handover_requests SET status='REJECTED', decision_note=?, decided_at=? WHERE id=?",
            (reason, decided, request_id),
        )
        log_res = _append_log(
            c, user, req["evidence_id"], "SERAH_TERIMA_TOLAK", req["from_officer"], req["from_officer"],
            f"Serah-terima {request_id} ditolak: {reason}", ev["merkle_root"],
        )
    return {"request_id": request_id, "status": "REJECTED", "seq": log_res.get("seq"), "entry_hash": log_res["entry_hash"]}


# ------------------------------------------------------------------ Merkle Proof
def make_proof(evidence_id: str) -> dict:
    with db.connect() as c:
        ev = c.execute("SELECT * FROM evidence WHERE id=?", (evidence_id,)).fetchone()
        if ev is None:
            raise KeyError(evidence_id)
        b = c.execute("SELECT * FROM batches WHERE id=?", (ev["batch_id"],)).fetchone()
    manifest = json.loads(b["manifest"])
    levels = merkle.build_levels([m["sha3"] for m in manifest])
    return {
        "evidence_id": evidence_id, "batch_id": b["id"], "filename": ev["filename"], "index": ev["idx"],
        "data_hash": manifest[ev["idx"]]["sha3"], "path": merkle.get_proof(levels, ev["idx"]),
        "merkle_root": levels[-1][0], "algorithm": b["algorithm"], "signature": b["signature"],
    }


def verify_proof_package(pkg: dict) -> dict:
    """Periksa paket bukti: (1) jalur sibling mencapai root, (2) root sama dengan yang tersimpan,
    (3) tanda tangan batch atas root tersebut valid."""
    try:
        path_ok = merkle.verify_proof(pkg["data_hash"], pkg["path"], pkg["merkle_root"])
    except Exception:
        path_ok = False
    with db.connect() as c:
        b = c.execute("SELECT * FROM batches WHERE id=?", (pkg.get("batch_id"),)).fetchone()
        if b is None:
            return {"path_ok": path_ok, "root_match": False, "signature_ok": False,
                    "passed": False, "msg": "Batch tidak ditemukan."}
        root_match = b["merkle_root"] == pkg.get("merkle_root")
        sig_ok, msg = audit.verify_batch_signature(c, b)
    return {"path_ok": path_ok, "root_match": root_match, "signature_ok": sig_ok,
            "passed": bool(path_ok and root_match and sig_ok), "msg": msg}
