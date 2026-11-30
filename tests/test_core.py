"""Uji unit dan skenario manipulasi. Jalankan:  python -m unittest -v   (atau: pytest -v)"""
import os
import shutil
import tempfile
import unittest

from core import audit, db, demo_attack, merkle, service, signer
from core.hashing import sha3_hex

FILES = [
    ("laporan.txt", b"isi laporan forensik"),
    ("citra.bin", bytes(range(256)) * 4),
    ("log.csv", b"waktu,aksi\n1,login\n2,hapus\n"),
    ("catatan.md", b"# catatan penyidik\nbukti A"),
]


class MerkleTests(unittest.TestCase):
    def test_proof_all_sizes(self):
        for n in range(1, 10):
            hashes = [sha3_hex(bytes([i])) for i in range(n)]
            lv = merkle.build_levels(hashes)
            root = lv[-1][0]
            for i in range(n):
                self.assertTrue(merkle.verify_proof(hashes[i], merkle.get_proof(lv, i), root), (n, i))

    def test_proof_rejects_wrong_data(self):
        hashes = [sha3_hex(bytes([i])) for i in range(5)]
        lv = merkle.build_levels(hashes)
        self.assertFalse(merkle.verify_proof(sha3_hex(b"lain"), merkle.get_proof(lv, 2), lv[-1][0]))

    def test_order_matters(self):
        h = [sha3_hex(bytes([i])) for i in range(4)]
        self.assertNotEqual(merkle.merkle_root(h), merkle.merkle_root([h[1], h[0], h[2], h[3]]))


class SignerTests(unittest.TestCase):
    def test_roundtrip_and_tamper(self):
        for alg in signer.available_algorithms():
            pk, sk = signer.generate_keypair(alg)
            sig = signer.sign(alg, sk, b"pesan")
            self.assertTrue(signer.verify(alg, pk, b"pesan", sig), alg)
            self.assertFalse(signer.verify(alg, pk, b"pesan!", sig), alg)
            bad = bytearray(sig)
            bad[0] ^= 1
            self.assertFalse(signer.verify(alg, pk, b"pesan", bytes(bad)), alg)


class SystemTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        os.environ["CAPSTONE_DATA"] = self.tmp
        db.init()
        self.admin_id = service.register_officer("Admin", "ADMIN", "kata-sandi-1")
        self.b_id = service.register_officer("Budi", "PETUGAS", "kata-sandi-2")
        self.aud_id = service.register_officer("Auditor", "AUDITOR", "kata-sandi-3")
        self.admin = service.login(self.admin_id, "kata-sandi-1")
        self.budi = service.login(self.b_id, "kata-sandi-2")
        self.res = service.register_batch(self.admin, FILES, "KASUS-01", "uji")
        self.bid = self.res["batch_id"]

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # --- kondisi aman
    def test_clean_state_passes(self):
        self.assertTrue(audit.verify_batch(self.bid)["passed"])
        self.assertTrue(audit.verify_chain()["ok"])
        self.assertTrue(audit.verify_all()["passed"])

    def test_wrong_password(self):
        with self.assertRaises(service.AuthError):
            service.login(self.b_id, "salah-salah")

    def test_auditor_cannot_upload(self):
        aud = service.login(self.aud_id, "kata-sandi-3")
        with self.assertRaises(service.RuleError):
            service.register_batch(aud, FILES, "X")

    def test_duplicate_names_rejected(self):
        with self.assertRaises(service.RuleError):
            service.register_batch(self.admin, [("a.txt", b"1"), ("a.txt", b"2")], "K")

    # --- skenario manipulasi (sesuai Tabel 1 proposal)
    def test_flip_byte_detected(self):
        demo_attack.flip_byte(self.bid, 2)
        r = audit.verify_batch(self.bid)
        self.assertFalse(r["passed"])
        self.assertEqual(r["bad_indices"], [2])
        self.assertEqual(r["files"][2]["status"], "BERUBAH")

    def test_delete_detected(self):
        demo_attack.delete_file(self.bid, 1)
        r = audit.verify_batch(self.bid)
        self.assertFalse(r["passed"])
        self.assertEqual(r["files"][1]["status"], "HILANG")

    def test_swap_detected(self):
        demo_attack.swap_files(self.bid, 0, 3)
        r = audit.verify_batch(self.bid)
        self.assertFalse(r["passed"])
        self.assertEqual(sorted(r["bad_indices"]), [0, 3])

    def test_extra_file_detected_on_upload_mode(self):
        up = dict(FILES)
        up["tambahan.txt"] = b"asing"
        r = audit.verify_batch(self.bid, uploaded=up)
        self.assertFalse(r["passed"])
        self.assertEqual(r["extras"], ["tambahan.txt"])

    def test_upload_mode_modified_file(self):
        up = dict(FILES)
        up["laporan.txt"] = b"isi laporan forensik."
        r = audit.verify_batch(self.bid, uploaded=up)
        self.assertEqual(r["bad_indices"], [0])
        self.assertFalse(r["passed"])
        self.assertTrue(audit.verify_batch(self.bid, uploaded=dict(FILES))["passed"])

    def test_stored_root_changed(self):
        demo_attack.change_stored_root(self.bid)
        r = audit.verify_batch(self.bid)
        self.assertFalse(r["passed"])
        self.assertFalse(r["root_consistent"])
        self.assertFalse(r["signature_ok"])

    def test_sophisticated_attack_caught_by_signature(self):
        demo_attack.sophisticated(self.bid, 1)
        r = audit.verify_batch(self.bid)
        # semuanya tampak konsisten ...
        self.assertTrue(r["root_consistent"])
        self.assertTrue(r["rows_consistent"])
        self.assertEqual(r["bad_indices"], [])
        # ... tetapi tanda tangan atas manifest/root asli tidak cocok lagi
        self.assertFalse(r["signature_ok"])
        self.assertFalse(r["passed"])

    def test_log_entry_edit_detected(self):
        demo_attack.edit_log_note(2)
        c = audit.verify_chain()
        self.assertFalse(c["ok"])
        self.assertEqual(c["first_bad_seq"], 2)

    def test_log_entry_delete_detected(self):
        demo_attack.delete_log_entry(2)
        c = audit.verify_chain()
        self.assertFalse(c["ok"])
        self.assertEqual(c["first_bad_seq"], 3)

    def test_restore_all(self):
        demo_attack.flip_byte(self.bid, 0)
        demo_attack.sophisticated(self.bid, 2)
        demo_attack.edit_log_note(1)
        demo_attack.delete_file(self.bid, 3)
        self.assertGreater(demo_attack.pending(), 0)
        demo_attack.restore_all()
        self.assertEqual(demo_attack.pending(), 0)
        self.assertTrue(audit.verify_all()["passed"])

    # --- serah-terima
    def test_handover_rules(self):
        ev = self.res["evidence_ids"][0]
        self.assertEqual(service.current_holder(ev), self.admin_id)
        with self.assertRaises(service.RuleError):  # bukan pemegang
            service.handover(self.budi, ev, "SERAH_TERIMA", self.admin_id)
        with self.assertRaises(service.RuleError):  # ke diri sendiri
            service.handover(self.admin, ev, "SERAH_TERIMA", self.admin_id)
        with self.assertRaises(service.RuleError):  # ke auditor
            service.handover(self.admin, ev, "SERAH_TERIMA", self.aud_id)
        out = service.handover(self.admin, ev, "SERAH_TERIMA", self.b_id, "untuk analisis")
        self.assertEqual(out["integrity"], "LULUS")
        self.assertEqual(service.current_holder(ev), self.b_id)
        service.handover(self.budi, ev, "PEMERIKSAAN", None, "cek visual")
        self.assertEqual(service.current_holder(ev), self.b_id)
        self.assertEqual(len(service.history(ev)), 3)
        self.assertTrue(audit.verify_chain()["ok"])

    def test_handover_records_failed_integrity(self):
        demo_attack.flip_byte(self.bid, 0)
        ev = self.res["evidence_ids"][0]
        out = service.handover(self.admin, ev, "SERAH_TERIMA", self.b_id)
        self.assertEqual(out["integrity"], "GAGAL")

    # --- Merkle Proof
    def test_proof_package(self):
        pkg = service.make_proof(self.res["evidence_ids"][2])
        self.assertTrue(service.verify_proof_package(pkg)["passed"])
        bad = dict(pkg, data_hash=sha3_hex(b"lain"))
        self.assertFalse(service.verify_proof_package(bad)["passed"])
        bad2 = dict(pkg, merkle_root=sha3_hex(b"root palsu"))
        self.assertFalse(service.verify_proof_package(bad2)["passed"])


if __name__ == "__main__":
    unittest.main()
