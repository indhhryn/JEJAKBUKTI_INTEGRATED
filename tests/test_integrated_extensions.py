"""Pengujian integrasi untuk enkripsi vault, paket share, checkpoint, dan eksperimen."""
import json
import os
import shutil
import tempfile
import unittest

from core import audit, checkpoint, db, experiment, seal, service, sharing, vault_crypto


class IntegratedVaultTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="jejakbukti_test_")
        os.environ["CAPSTONE_DATA"] = self.tmp
        for k in ("JEJAKBUKTI_SHARE1_DIR", "JEJAKBUKTI_SHARE2_DIR", "JEJAKBUKTI_SHARE3_DIR"):
            os.environ.pop(k, None)
        db.init()
        self.officer_id = service.register_officer("Admin Integrasi", "ADMIN", "kata-sandi-uji")
        self.user = service.login(self.officer_id, "kata-sandi-uji")
        self.original_files = [("barang.txt", b"BUKTI RAHASIA JEJAKBUKTI\x00\x01"),
                               ("foto.bin", bytes(range(256)) * 3)]
        self.result = service.register_batch(self.user, self.original_files, "KASUS-INTEGRASI", "uji integrasi")
        self.batch_id = self.result["batch_id"]

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)
        os.environ.pop("CAPSTONE_DATA", None)
        for k in ("JEJAKBUKTI_SHARE1_DIR", "JEJAKBUKTI_SHARE2_DIR", "JEJAKBUKTI_SHARE3_DIR"):
            os.environ.pop(k, None)

    def test_vault_is_ciphertext_and_audit_passes(self):
        with db.connect() as c:
            rows = c.execute("SELECT * FROM evidence WHERE batch_id=? ORDER BY idx", (self.batch_id,)).fetchall()
        for row, (_, plaintext) in zip(rows, self.original_files):
            blob = (db.data_dir() / row["vault_path"]).read_bytes()
            self.assertNotEqual(blob, plaintext)
            self.assertNotIn(plaintext, blob)
        self.assertTrue(audit.verify_batch(self.batch_id)["passed"])

    def test_two_of_three_shares_are_sufficient(self):
        vault_crypto.share_path(self.batch_id, 3).unlink()
        report = audit.verify_batch(self.batch_id)
        self.assertTrue(report["passed"])
        self.assertEqual(sum(x["Valid"] for x in report["share_status"]), 2)

    def test_one_share_cannot_open_vault(self):
        vault_crypto.share_path(self.batch_id, 2).unlink()
        vault_crypto.share_path(self.batch_id, 3).unlink()
        report = audit.verify_batch(self.batch_id)
        self.assertFalse(report["passed"])
        self.assertFalse(report["key_recovery_ok"])
        self.assertTrue(all(f["status"] == "TERKUNCI" for f in report["files"]))

    def test_tampered_share_is_rejected_but_two_other_shares_work(self):
        p = vault_crypto.share_path(self.batch_id, 1)
        pkg = json.loads(p.read_text(encoding="utf-8"))
        pkg["share"] = pkg["share"][:-1] + ("0" if pkg["share"][-1] != "0" else "1")
        p.write_text(json.dumps(pkg), encoding="utf-8")
        report = audit.verify_batch(self.batch_id)
        self.assertTrue(report["passed"])
        self.assertEqual(sum(x["Valid"] for x in report["share_status"]), 2)

    def test_ciphertext_tamper_is_detected(self):
        with db.connect() as c:
            row = c.execute("SELECT * FROM evidence WHERE batch_id=? ORDER BY idx LIMIT 1", (self.batch_id,)).fetchone()
        path = db.data_dir() / row["vault_path"]
        blob = bytearray(path.read_bytes())
        blob[len(blob) // 2] ^= 0x01
        path.write_bytes(blob)
        report = audit.verify_batch(self.batch_id)
        self.assertFalse(report["passed"])
        self.assertFalse(report["cipher_integrity_ok"])

    def test_seal_can_restore_vault_even_if_all_vault_shares_are_lost(self):
        sealed = seal.create_seal(self.user, self.batch_id, 3, 5)
        for idx in (1, 2, 3):
            vault_crypto.share_path(self.batch_id, idx).unlink(missing_ok=True)
        with db.connect() as c:
            rows = c.execute("SELECT * FROM evidence WHERE batch_id=? ORDER BY idx", (self.batch_id,)).fetchall()
        for r in rows:
            (db.data_dir() / r["vault_path"]).unlink(missing_ok=True)
        recovered = seal.recover(sealed["seal_id"], sealed["shares"][:3])
        self.assertTrue(recovered["ok"])
        self.assertIsNotNone(recovered["vault_key"])
        restored = seal.restore_to_vault(self.user, sealed["seal_id"], sealed["shares"][:3])
        self.assertTrue(restored["restored"])
        self.assertTrue(restored["report"]["passed"])

    def test_seal_restore_reuses_original_ciphertext_bytes(self):
        with db.connect() as c:
            rows = c.execute("SELECT * FROM evidence WHERE batch_id=? ORDER BY idx", (self.batch_id,)).fetchall()
        original = {(r["id"]): (db.data_dir() / r["vault_path"]).read_bytes() for r in rows}
        sealed = seal.create_seal(self.user, self.batch_id, 2, 3)
        (db.data_dir() / rows[0]["vault_path"]).write_bytes(b"tampered ciphertext")
        restored = seal.restore_to_vault(self.user, sealed["seal_id"], sealed["shares"][:2])
        self.assertTrue(restored["restored"])
        for r in rows:
            actual = (db.data_dir() / r["vault_path"]).read_bytes()
            self.assertEqual(actual, original[r["id"]])

    def test_seal_recovery_refuses_invalid_seal_before_using_shares(self):
        sealed = seal.create_seal(self.user, self.batch_id, 2, 3)
        with db.connect() as c:
            c.execute("UPDATE seals SET k=1 WHERE id=?", (sealed["seal_id"],))
        recovered = seal.recover(sealed["seal_id"], sealed["shares"][:2])
        self.assertFalse(recovered["ok"])
        self.assertEqual(recovered["valid_count"], 0)

    def test_external_share_package_import_checks_signature_and_index(self):
        raw = vault_crypto.export_share_package(self.batch_id, 1)
        result = vault_crypto.install_share_package(self.batch_id, 1, raw)
        self.assertIn("Tanda tangan", result["message"])
        with self.assertRaises(vault_crypto.VaultCryptoError):
            vault_crypto.install_share_package(self.batch_id, 2, raw)

    def test_plaintext_upload_comparison_does_not_need_vault_share(self):
        vault_crypto.share_path(self.batch_id, 1).unlink()
        vault_crypto.share_path(self.batch_id, 2).unlink()
        uploaded = {name: data for name, data in self.original_files}
        report = audit.verify_batch(self.batch_id, uploaded)
        self.assertTrue(report["passed"])

    def test_checkpoint_package_and_inclusion_proof(self):
        pkg = checkpoint.create(self.user)
        verified = checkpoint.verify_package(pkg)
        self.assertTrue(verified["passed"])
        proof = checkpoint.inclusion_proof(pkg, 0)
        self.assertTrue(checkpoint.verify_inclusion(proof))
        tampered = dict(pkg)
        tampered["event_hashes"] = list(pkg["event_hashes"])
        tampered["event_hashes"][0] = "f" * 64
        self.assertFalse(checkpoint.verify_package(tampered)["passed"])

    def test_checkpoint_external_trust_fingerprint(self):
        pkg = checkpoint.create(self.user)
        self.assertTrue(checkpoint.verify_package(pkg, pkg["signer_fingerprint"])["passed"])
        self.assertFalse(checkpoint.verify_package(pkg, "00" * 32)["passed"])

    def test_experiment_metric_pipeline(self):
        row = experiment._single_payload("2 KB", os.urandom(2 * 1024))
        self.assertTrue(row["Hash SHA3 cocok"])
        self.assertEqual(row["MSE rekonstruksi"], 0)
        self.assertTrue(row["Share kurang dari t ditolak"])
        self.assertTrue(row["Semua kombinasi t-dari-n berhasil"])
        self.assertTrue(row["Share termodifikasi ditolak tanda tangan"])
        self.assertGreater(row["Ciphertext (B)"], row["Payload (B)"])

    def test_secret_sharing_all_threshold_subsets(self):
        row = experiment._single_payload("uji", os.urandom(64), threshold=3, total=5)
        self.assertEqual(row["Kombinasi t-dari-n diuji"], 10)
        self.assertTrue(row["Semua kombinasi t-dari-n berhasil"])
        self.assertEqual(row["Toleransi share hilang (n-t)"], 2)
        self.assertEqual(row["Batas share bocor di bawah ambang (t-1)"], 2)

    def test_experiment_summary_has_mean_and_standard_deviation(self):
        row1 = experiment._single_payload("uji", os.urandom(32), threshold=2, total=3)
        row2 = experiment._single_payload("uji", os.urandom(32), threshold=2, total=3)
        summary = experiment.summarize_parameter_sweep([row1, row2])
        self.assertEqual(len(summary), 1)
        self.assertEqual(summary[0]["Jumlah ulangan"], 2)
        self.assertIn("Simpangan baku Enkripsi AES-GCM (ms)", summary[0])
        self.assertEqual(summary[0]["Hash cocok (%)"], 100.0)


if __name__ == "__main__":
    unittest.main()
