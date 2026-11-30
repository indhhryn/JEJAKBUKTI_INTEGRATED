"""Uji Shamir Secret Sharing dan Segel & Pemulihan. Jalankan: python -m unittest -v"""
import itertools
import os
import shutil
import tempfile
import unittest

from core import audit, db, demo_attack, seal, service, sharing
from core.hashing import sha3_hex

FILES = [
    ("laporan.txt", b"isi laporan forensik"),
    ("citra.bin", bytes(range(256)) * 4),
    ("log.csv", b"waktu,aksi\n1,login\n2,hapus\n"),
    ("catatan.md", b"# catatan penyidik\nbukti A"),
]


class ShamirTests(unittest.TestCase):
    def setUp(self):
        self.secret = os.urandom(32)
        self.shares = sharing.split(self.secret, 3, 5, "SEAL-TEST")

    def test_257_bit_prime_field_share_encoding(self):
        self.assertEqual(sharing.PRIME, 2**256 + 297)
        self.assertEqual(sharing.PRIME.bit_length(), 257)
        self.assertLess(int.from_bytes(b"\xff" * 32, "big"), sharing.PRIME)
        decoded = sharing.decode_share(self.shares[0])
        self.assertTrue(self.shares[0].startswith("SS2."))
        self.assertEqual(len(decoded["y"].to_bytes(33, "big")), 33)

    def test_any_k_of_n_recovers(self):
        for combo in itertools.combinations(self.shares, 3):
            got = sharing.combine([sharing.decode_share(s) for s in combo])
            self.assertEqual(got, self.secret)

    def test_more_than_k_also_works(self):
        got = sharing.combine([sharing.decode_share(s) for s in self.shares])
        self.assertEqual(got, self.secret)

    def test_fewer_than_k_rejected(self):
        with self.assertRaises(sharing.ShareError):
            sharing.combine([sharing.decode_share(s) for s in self.shares[:2]])

    def test_k_minus_1_shares_cannot_reconstruct(self):
        # Uji API: jumlah share di bawah k harus ditolak. Kerahasiaan sempurna
        # (tidak ada informasi tentang S) berasal dari argumen matematis Shamir,
        # bukan dibuktikan oleh uji unit ini.
        with self.assertRaises(sharing.ShareError):
            sharing.combine([sharing.decode_share(s) for s in self.shares[:2]])

    def test_wrong_share_gives_wrong_key(self):
        d = [sharing.decode_share(s) for s in self.shares[:3]]
        d[0] = dict(d[0], y=(d[0]["y"] + 1) % sharing.PRIME)
        try:
            self.assertNotEqual(sharing.combine(d), self.secret)
        except sharing.ShareError:
            pass

    def test_duplicate_and_mixed_seals_rejected(self):
        d = [sharing.decode_share(s) for s in self.shares[:3]]
        with self.assertRaises(sharing.ShareError):
            sharing.combine([d[0], d[0], d[1]])
        other = sharing.split(os.urandom(32), 3, 5, "SEAL-LAIN")
        with self.assertRaises(sharing.ShareError):
            sharing.combine([d[0], d[1], sharing.decode_share(other[2])])

    def test_checksum_detects_typo(self):
        bad = self.shares[0][:-8] + ("0" if self.shares[0][-8] != "0" else "1") + self.shares[0][-7:]
        with self.assertRaises(sharing.ShareError):
            sharing.decode_share(bad)

    def test_parameter_validation(self):
        with self.assertRaises(ValueError):
            sharing.split(os.urandom(32), 1, 3, "S")
        with self.assertRaises(ValueError):
            sharing.split(os.urandom(32), 4, 3, "S")
        with self.assertRaises(ValueError):
            sharing.split(b"pendek", 2, 3, "S")


class SealTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        os.environ["CAPSTONE_DATA"] = self.tmp
        db.init()
        self.admin_id = service.register_officer("Admin", "ADMIN", "kata-sandi-1")
        self.aud_id = service.register_officer("Auditor", "AUDITOR", "kata-sandi-3")
        self.admin = service.login(self.admin_id, "kata-sandi-1")
        self.res = service.register_batch(self.admin, FILES, "KASUS-01", "uji")
        self.bid = self.res["batch_id"]
        self.sealed = seal.create_seal(self.admin, self.bid, 3, 5)
        self.sid = self.sealed["seal_id"]
        self.shares = self.sealed["shares"]

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_vault_not_changed_by_seal_and_audit_still_passes(self):
        self.assertTrue(audit.verify_all()["passed"])
        self.assertTrue(seal.verify_seal(self.sid)["passed"])

    def test_shares_are_not_stored(self):
        with db.connect() as c:
            row = dict(c.execute("SELECT * FROM seals WHERE id=?", (self.sid,)).fetchone())
        blob = " ".join(str(v) for v in row.values())
        for s in self.shares:
            self.assertNotIn(s, blob)
        self.assertEqual(len(__import__("json").loads(row["commitments"])), 5)

    def test_recover_with_k_shares(self):
        rec = seal.recover(self.sid, self.shares[:3])
        self.assertTrue(rec["ok"] and rec["root_match"])
        self.assertEqual(dict(rec["files"]), dict(FILES))

    def test_recover_with_other_k_subset(self):
        rec = seal.recover(self.sid, [self.shares[4], self.shares[1], self.shares[2]])
        self.assertTrue(rec["ok"])

    def test_recover_with_too_few(self):
        rec = seal.recover(self.sid, self.shares[:2])
        self.assertFalse(rec["ok"])
        self.assertEqual(rec["valid_count"], 2)

    def test_fake_share_is_flagged_and_not_counted(self):
        fake = sharing.split(os.urandom(32), 3, 5, self.sid)[0]  # format sah, tetapi bukan milik segel ini
        rec = seal.recover(self.sid, [fake, self.shares[1], self.shares[2]])
        self.assertFalse(rec["ok"])
        self.assertEqual(rec["valid_count"], 2)
        self.assertTrue(any("❌" in s["Status"] for s in rec["share_status"]))

    def test_duplicate_share_not_double_counted(self):
        rec = seal.recover(self.sid, [self.shares[0], self.shares[0], self.shares[1]])
        self.assertFalse(rec["ok"])
        self.assertEqual(rec["valid_count"], 2)

    def test_tampered_ciphertext_detected(self):
        p = os.path.join(self.tmp, "sealed", f"{self.sid}.enc")
        with open(p, "rb") as f:
            data = bytearray(f.read())
        data[40] ^= 1
        with open(p, "wb") as f:
            f.write(bytes(data))
        self.assertFalse(seal.verify_seal(self.sid)["cipher_ok"])
        rec = seal.recover(self.sid, self.shares[:3])
        self.assertFalse(rec["ok"])

    def test_tampered_seal_metadata_detected(self):
        with db.connect() as c:
            c.execute("UPDATE seals SET k=2 WHERE id=?", (self.sid,))
        self.assertFalse(seal.verify_seal(self.sid)["signature_ok"])

    def test_seal_refused_for_tampered_batch(self):
        demo_attack.flip_byte(self.bid, 0)
        with self.assertRaises(service.RuleError):
            seal.create_seal(self.admin, self.bid, 2, 3)

    def test_auditor_cannot_seal(self):
        aud = service.login(self.aud_id, "kata-sandi-3")
        with self.assertRaises(service.RuleError):
            seal.create_seal(aud, self.bid, 2, 3)

    def test_invalid_threshold(self):
        with self.assertRaises(service.RuleError):
            seal.create_seal(self.admin, self.bid, 5, 3)
        with self.assertRaises(service.RuleError):
            seal.create_seal(self.admin, self.bid, 1, 3)

    # --- pemulihan nyata
    def test_restore_after_modified_file(self):
        demo_attack.flip_byte(self.bid, 2)
        self.assertFalse(audit.verify_batch(self.bid)["passed"])
        out = seal.restore_to_vault(self.admin, self.sid, self.shares[:3])
        self.assertTrue(out["restored"])
        self.assertTrue(out["report"]["passed"])

    def test_restore_after_deleted_file(self):
        demo_attack.delete_file(self.bid, 1)
        self.assertFalse(audit.verify_batch(self.bid)["passed"])
        out = seal.restore_to_vault(self.admin, self.sid, [self.shares[0], self.shares[3], self.shares[4]])
        self.assertTrue(out["report"]["passed"])

    def test_restore_refused_with_too_few_shares(self):
        demo_attack.delete_file(self.bid, 1)
        out = seal.restore_to_vault(self.admin, self.sid, self.shares[:2])
        self.assertFalse(out["restored"])
        self.assertFalse(audit.verify_batch(self.bid)["passed"])

    def test_chain_still_valid_after_seal_and_restore(self):
        demo_attack.flip_byte(self.bid, 0)
        seal.restore_to_vault(self.admin, self.sid, self.shares[:3])
        self.assertTrue(audit.verify_chain()["ok"])

    def test_seal_and_restore_do_not_change_holder(self):
        ev = self.res["evidence_ids"][0]
        holder_before = service.current_holder(ev)
        seal.restore_to_vault(self.admin, self.sid, self.shares[:3])
        self.assertEqual(service.current_holder(ev), holder_before)
        actions = [h["action"] for h in service.history(ev)]
        self.assertIn("SEGEL", actions)
        self.assertIn("PEMULIHAN", actions)


if __name__ == "__main__":
    unittest.main()
