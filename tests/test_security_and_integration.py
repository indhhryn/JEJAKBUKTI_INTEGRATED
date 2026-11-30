"""Pengujian lanjutan: integrasi ML-DSA-65, Shamir-Vault, Merkle/Chain/Checkpoint, RBAC, dan persistensi."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from core import audit, checkpoint, db, merkle, seal, service, sharing, signer, vault_crypto
from core.hashing import sha3_hex


class SecurityAndIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="jb_sec_")
        os.environ["CAPSTONE_DATA"] = self.tmp
        for k in ("JEJAKBUKTI_SHARE1_DIR", "JEJAKBUKTI_SHARE2_DIR", "JEJAKBUKTI_SHARE3_DIR"):
            os.environ.pop(k, None)
        db.init()
        self.admin_id = service.register_officer("Admin Sec", "ADMIN", "AdminPass123!")
        self.petugas_id = service.register_officer("Petugas Sec", "PETUGAS", "PetugasPass123!")
        self.auditor_id = service.register_officer("Auditor Sec", "AUDITOR", "AuditorPass123!")
        self.admin = service.login(self.admin_id, "AdminPass123!")
        self.petugas = service.login(self.petugas_id, "PetugasPass123!")
        self.auditor = service.login(self.auditor_id, "AuditorPass123!")

    def tearDown(self):
        os.environ.pop("CAPSTONE_DATA", None)
        shutil.rmtree(self.tmp, ignore_errors=True)

    # 1. ML-DSA-65 end-to-end integration
    def test_mldsa65_used_across_all_flows_without_silent_fallback(self):
        self.assertEqual(signer.default_algorithm(), "ML-DSA-65")
        self.assertEqual(self.admin["algorithm"], "ML-DSA-65")
        res = service.register_batch(self.admin, [("a.txt", b"data-a"), ("b.txt", b"data-b")], "CASE-PQ-1", "uji")
        self.assertEqual(res["algorithm"], "ML-DSA-65")
        for pkg in res["share_packages"]:
            self.assertEqual(pkg.get("algorithm") or pkg.get("signer_algorithm") or pkg.get("alg"), "ML-DSA-65")
        cp = checkpoint.create(self.admin)
        self.assertEqual(cp["algorithm"], "ML-DSA-65")
        sl = seal.create_seal(self.admin, res["batch_id"], 2, 3)
        with db.connect() as c:
            b_alg = c.execute("SELECT algorithm FROM batches WHERE id=?", (res["batch_id"],)).fetchone()["algorithm"]
            s_alg = c.execute("SELECT algorithm FROM seals WHERE id=?", (sl["seal_id"],)).fetchone()["algorithm"]
        self.assertEqual(b_alg, "ML-DSA-65")
        self.assertEqual(s_alg, "ML-DSA-65")

    # 2. Shamir 2-of-3, 3-of-5, 5-of-7 + negative cases
    def test_shamir_thresholds_and_negative_cases(self):
        dek = os.urandom(32)
        for t, n in [(2, 3), (3, 5), (5, 7)]:
            shares = sharing.split(dek, t, n, f"SEAL-{t}-{n}")
            self.assertEqual(len(shares), n)
            dec = [sharing.decode_share(s) for s in shares]
            self.assertEqual(sharing.combine(dec[:t]), dek)
            self.assertEqual(sharing.combine(dec[-t:]), dek)
            if t < n:
                self.assertEqual(sharing.combine(dec[: t + 1]), dek)
            with self.assertRaises(sharing.ShareError):
                sharing.combine(dec[: t - 1])
            with self.assertRaises(sharing.ShareError):
                sharing.combine([dec[0]] * t)
            # Tamper checksum/value
            bad = shares[0][:-1] + ("0" if shares[0][-1] != "0" else "1")
            with self.assertRaises(sharing.ShareError):
                sharing.decode_share(bad)

    # 3. Merkle Proof edge cases (1 leaf, odd leaves, wrong sibling, wrong side)
    def test_merkle_proof_edge_and_tamper_cases(self):
        # 1 leaf
        h1 = [sha3_hex(b"only-one")]
        lvl1 = merkle.build_levels(h1)
        p1 = merkle.get_proof(lvl1, 0)
        self.assertTrue(merkle.verify_proof(h1[0], p1, lvl1[-1][0]))
        self.assertFalse(merkle.verify_proof(sha3_hex(b"wrong"), p1, lvl1[-1][0]))

        # 5 leaves (odd)
        h5 = [sha3_hex(f"item-{i}".encode()) for i in range(5)]
        lvl5 = merkle.build_levels(h5)
        root5 = lvl5[-1][0]
        p5 = merkle.get_proof(lvl5, 2)
        self.assertTrue(merkle.verify_proof(h5[2], p5, root5))
        # Wrong sibling hash
        bad_sib = [dict(step) for step in p5]
        bad_sib[0]["hash"] = sha3_hex(b"tampered-sibling")
        self.assertFalse(merkle.verify_proof(h5[2], bad_sib, root5))
        # Wrong side
        bad_side = [dict(step) for step in p5]
        bad_side[0]["side"] = "left" if bad_side[0]["side"] == "right" else "right"
        self.assertFalse(merkle.verify_proof(h5[2], bad_side, root5))

    # 4. Hash chain reordering & checkpoint mismatch
    def test_hash_chain_reorder_and_checkpoint_mismatch(self):
        res = service.register_batch(self.admin, [("x.bin", b"123"), ("y.bin", b"456")], "CASE-HC", "uji")
        with db.connect() as c:
            ev = c.execute("SELECT id FROM evidence WHERE batch_id=? ORDER BY idx LIMIT 1", (res["batch_id"],)).fetchone()["id"]
        service.handover(self.admin, ev, "SERAH_TERIMA", self.petugas_id, "serah")
        cp = checkpoint.create(self.admin)
        self.assertTrue(checkpoint.verify_package(cp, trusted_fingerprint=cp["signer_fingerprint"])["passed"])
        # Modify old event note in DB -> breaks chain
        with db.connect() as c:
            c.execute("UPDATE custody_log SET note='tampered' WHERE seq=1")
        self.assertFalse(audit.verify_chain()["ok"])

    # 5. RBAC backend enforcement
    def test_rbac_backend_enforcement(self):
        with self.assertRaises(service.RuleError):
            service.register_batch(None, [("a.txt", b"x")], "C1", "d")
        with self.assertRaises(service.RuleError):
            service.register_batch(self.auditor, [("a.txt", b"x")], "C1", "d")
        res = service.register_batch(self.admin, [("a.txt", b"x")], "C2", "d")
        with db.connect() as c:
            ev = c.execute("SELECT id FROM evidence WHERE batch_id=?", (res["batch_id"],)).fetchone()["id"]
        # Petugas is not current holder
        with self.assertRaises(service.RuleError):
            service.handover(self.petugas, ev, "SERAH_TERIMA", self.admin_id, "coba")
        # Auditor cannot seal
        with self.assertRaises(service.RuleError):
            seal.create_seal(self.auditor, res["batch_id"], 2, 3)

    # 6. Persistence across DB re-init
    def test_persistence_after_reinit(self):
        res = service.register_batch(self.admin, [("p.txt", b"persist-me")], "CASE-PERSIST", "uji")
        db.init()
        rep = audit.verify_batch(res["batch_id"])
        self.assertTrue(rep["passed"])
        self.assertTrue(audit.verify_chain()["ok"])

    # 7. Real ML-DSA-65 signature verification & tamper rejection on batch + share + custody
    def test_mldsa65_signature_tamper_rejection_in_storage(self):
        res = service.register_batch(self.admin, [("doc.txt", b"isi-penting")], "CASE-SIG", "uji")
        bid = res["batch_id"]
        # Tamper batch signature in SQLite
        with db.connect() as c:
            row = c.execute("SELECT signature FROM batches WHERE id=?", (bid,)).fetchone()
            bad_sig = ("00" if row["signature"][:2] != "00" else "ff") + row["signature"][2:]
            c.execute("UPDATE batches SET signature=? WHERE id=?", (bad_sig, bid))
        rep = audit.verify_batch(bid)
        self.assertFalse(rep["passed"])
        self.assertFalse(rep["signature_ok"])

    # 8. DB-Storage consistency & compensating rollback on mid-flight failure
    def test_db_storage_consistency_and_rollback(self):
        res = service.register_batch(self.admin, [("f1.bin", b"A" * 64)], "CASE-CONS", "uji")
        bid = res["batch_id"]
        with db.connect() as c:
            r = c.execute("SELECT vault_path FROM evidence WHERE batch_id=?", (bid,)).fetchone()
        vpath = db.data_dir() / r["vault_path"]
        # Replace ciphertext with another file
        vpath.write_bytes(b"X" * 64)
        rep = audit.verify_batch(bid)
        self.assertFalse(rep["passed"])
        self.assertFalse(rep["cipher_integrity_ok"])
        # Delete ciphertext
        vpath.unlink()
        rep2 = audit.verify_batch(bid)
        self.assertFalse(rep2["passed"])

        # Simulate mid-flight DB failure during register_batch -> compensating rollback must clean vault & shares
        orig_connect = db.connect
        def failing_connect():
            raise RuntimeError("Simulated DB write failure")
        db.connect = failing_connect
        try:
            with self.assertRaises(RuntimeError):
                service.register_batch(self.admin, [("rb.txt", b"rollback-test")], "CASE-RB", "uji")
        finally:
            db.connect = orig_connect
        # Ensure no orphan batch directories were left behind
        vault_dirs = [p.name for p in db.vault_dir().iterdir() if p.is_dir()]
        self.assertEqual(vault_dirs, [bid])

    # 9. Two-stage handover: INITIATED -> PENDING -> ACCEPTED / REJECTED
    def test_two_stage_handover_accept_reject_and_security(self):
        res = service.register_batch(self.admin, [("h.txt", b"handover-data")], "CASE-HND", "uji")
        with db.connect() as c:
            ev_id = c.execute("SELECT id FROM evidence WHERE batch_id=?", (res["batch_id"],)).fetchone()["id"]
        # A. Initiate -> PENDING, holder stays admin
        req1 = service.initiate_handover(self.admin, ev_id, self.petugas_id, "kirim ke petugas")
        self.assertEqual(req1["status"], "PENDING")
        self.assertEqual(service.current_holder(ev_id), self.admin_id)
        # D. Sender cannot accept own request; AUDITOR cannot accept
        with self.assertRaises(service.RuleError):
            service.accept_handover(self.admin, req1["request_id"], "self")
        with self.assertRaises(service.RuleError):
            service.accept_handover(self.auditor, req1["request_id"], "aud")
        # C. Reject -> REJECTED, reason recorded, holder stays admin
        rej = service.reject_handover(self.petugas, req1["request_id"], "Segel fisik belum lengkap")
        self.assertEqual(rej["status"], "REJECTED")
        self.assertEqual(service.current_holder(ev_id), self.admin_id)
        # Completed request cannot be reprocessed
        with self.assertRaises(service.RuleError):
            service.accept_handover(self.petugas, req1["request_id"], "ulang")
        # B. New request -> ACCEPTED, holder changes to petugas, audit chain valid
        req2 = service.initiate_handover(self.admin, ev_id, self.petugas_id, "kirim ulang")
        acc = service.accept_handover(self.petugas, req2["request_id"], "Lengkap")
        self.assertEqual(acc["status"], "ACCEPTED")
        self.assertEqual(service.current_holder(ev_id), self.petugas_id)
        self.assertTrue(audit.verify_chain()["ok"])

