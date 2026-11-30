# JEJAKBUKTI — Dokumen Handoff Teknis untuk Pembaruan Laporan (Single Source of Truth)

**Tanggal Verifikasi:** 2026-11-29  
**Lokasi Workspace:** `E:\KRIPTO\JEJAKBUKTI_FINAL\JEJAKBUKTI_INTEGRATED`  
**Backup Sebelum Audit:** `E:\KRIPTO\_backup_before_audit_20261129`

---

## 1. Identitas Proyek
- **Nama Aplikasi:** JEJAKBUKTI — *Secure Digital Evidence & Secret Sharing Testbed*
- **Judul Resmi:** *“Sistem Rantai Penguasaan Bukti Digital dengan Kriptografi Pasca Kuantum dan Audit Terverifikasi Berbasis Pohon Merkle”*
- **Dua Metode Resmi:**
  1. **Kriptografi:** `AES-256-GCM`, `SHA3-256`, tanda tangan digital `ML-DSA-65` (FIPS 204 via `liboqs`, dengan fallback eksplisit `ECDSA-P256`), `Merkle Tree`, `Merkle Proof`, `Hash Chain`, dan `Checkpoint Audit`.
  2. **Secret Sharing:** `Shamir Secret Sharing` pada medan prima 257-bit $p = 2^{256} + 297$ (format paket `SS2`) untuk memecah Data Encryption Key (DEK) vault (`2-of-3`) dan kunci segel cadangan (`k-of-n`).
- **Catatan Ruang Lingkup:** Tidak menggunakan Steganografi maupun Watermarking. `ML-DSA-65` mengamankan lapisan tanda tangan digital; enkripsi vault tetap menggunakan `AES-256-GCM` dan hashing menggunakan `SHA3-256`.

---

## 2. Gambaran Sistem & Arsitektur Aktual
- **Stack:** Python `3.12.8`, Streamlit `1.67.0`, SQLite (`sqlite3`), Pandas `2.3.3`, Cryptography `46.0.7`, Graphviz `0.21`, Pytest `9.2.0`, `liboqs-python 0.16.0.2` + `liboqs` (`oqs.dll` di `.venv\Scripts\`).
- **Alur Data:** `app.py` (14 halaman UI) → `core/service.py` (RBAC & orkestrasi) → `core/vault_crypto.py` + `core/sharing.py` + `core/signer.py` + `core/merkle.py` → `core/db.py` (SQLite `capstone.db` + `vault/` + `share_vault/custodian_{1,2,3}/` + `keys/` + `checkpoints/`).

---

## 3. Implementasi Algoritma (Terverifikasi di Source Code)
| Komponen | File & Fungsi/Konstanta | Implementasi Aktual |
|---|---|---|
| **AES-256-GCM** | `core/vault_crypto.py` (`encrypt_bytes`, `decrypt_bytes`, `aad_for`) | DEK 32-byte acak per batch, nonce 12-byte unik per file, AAD `JEJAKBUKTI:VAULT:v1:<batch_id>:<evidence_id>`, verifikasi tag GCM (`InvalidTag`). |
| **SHA3-256** | `core/hashing.py` (`sha3_hex`, `canonical`) | Digest plaintext & ciphertext, leaf/node Merkle, hash kanonis JSON (`sort_keys=True`), dan hash entri `custody_log`. |
| **ML-DSA-65** | `core/signer.py` (`default_algorithm`, `generate_keypair`, `sign`, `verify`) | Memuat `oqs.dll` dari `.venv\Scripts\`. Default `ML-DSA-65` (`pk=1952 B`, `sk=4032 B`, `sig=3309 B`). Fallback klasik eksplisit: `ECDSA-P256`. |
| **Shamir Secret Sharing** | `core/sharing.py` (`PRIME = 2**256 + 297`, `split`, `combine`, `encode_share`, `decode_share`) | Medan prima 257-bit, format `SS2.<seal_id>.<k>.<n>.<x>.<y_hex>.<checksum6>`, interpolasi Lagrange, nilai `y` 33 byte (efisiensi elemen `32/33 ≈ 96,97%`). |
| **Merkle Tree & Proof** | `core/merkle.py` (`build_levels`, `merkle_root`, `get_proof`, `verify_proof`) | Domain separation (`0x00` leaf, `0x01` node). Mendukung 1 leaf, jumlah leaf ganjil/genap, dan verifikasi arah sibling (`left`/`right`). |
| **Hash Chain & Audit** | `core/audit.py` (`verify_batch`, `verify_chain`, `verify_all`) | Menautkan `prev_hash` → `entry_hash` dari `GENESIS`; memverifikasi tanda tangan tiap entri log, manifest, Merkle Root, share vault, dan dekripsi AES-GCM. |
| **Checkpoint & Segel** | `core/checkpoint.py` (`create`, `verify_package`), `core/seal.py` (`create_seal`, `recover`, `restore_to_vault`) | Checkpoint menandatangani `head_hash` & `merkle_root`. Segel cadangan `k-of-n` mengenkripsi plaintext + ciphertext asli + DEK untuk restore bit-per-bit. |

---

## 4. Pengguna & Hak Akses (RBAC Backend — `core/service.py`)
- **`ADMIN`:** Registrasi petugas, unggah batch bukti, serah-terima (jika pemegang aktif), buat & pulihkan segel, buat checkpoint, dan seluruh akses baca.
- **`PETUGAS`:** Unggah batch bukti, serah-terima (hanya jika `current_holder == user["id"]`), buat & pulihkan segel, buat checkpoint, dan akses baca.
- **`AUDITOR`:** Hanya akses baca/verifikasi (`verify_batch`, `verify_chain`, Merkle Proof, checkpoint verify). Ditolak (`RuleError`) pada `register_batch`, `handover`, dan `seal.create_seal`.
- **Autentikasi:** Kata sandi di-hash dengan `scrypt` (`n=2**14, r=8, p=1`) + salt 16-byte untuk mengenkripsi berkas kunci privat `keys/<officer_id>.key` (Fernet).

---

## 5. Daftar 14 Halaman Streamlit (`app.py`)
1. `Dasbor` · 2. `Petugas` · 3. `Unggah Bukti` · 4. `Pengelolaan Share Vault` · 5. `Serah-Terima` · 6. `Verifikasi` · 7. `Merkle Proof` · 8. `Checkpoint Audit` · 9. `Riwayat Custody` · 10. `Segel & Pemulihan` · 11. `Simulasi Serangan` · 12. `Eksperimen 10 Payload` · 13. `Benchmark Tanda Tangan` · 14. `Dokumentasi`.

---

## 6. Database & Penyimpanan (`core/db.py`)
- **Path Default:** `_PROJECT_ROOT / "data"` (CWD-independent; dapat di-override via `CAPSTONE_DATA`).
- **Database:** `data/capstone.db` dengan 6 tabel: `officers`, `batches`, `evidence`, `custody_log`, `checkpoints`, `seals`.
- **Rollback Kompensasi:** `register_batch()` menghapus direktori vault batch dan paket share jika transaksi SQLite gagal di tengah proses.

---

## 7. Hasil Pengujian & Eksperimen Aktual
- **Pengujian Otomatis (`ML-DSA-65` Aktif):**
  - `python -m compileall -q core tests app.py`: **LULUS** (exit code 0).
  - `pytest -q`: **70 lulus, 0 gagal, 0 skipped** (19.22s).
  - `python -m unittest discover -q`: **70 lulus, 0 gagal, 0 skipped** (18.416s).
  - *(62 test asli + 8 test keamanan/integrasi baru di `tests/test_security_and_integration.py`.)*
- **Eksperimen 10 Payload (`ML-DSA-65` vs `ECDSA-P256` Fallback):**
  - File utama `ML-DSA-65`: `antigravity_evidence/experiment_results.csv` (**90 baris**: 10 ukuran `1 KB`–`10 MB` × 3 konfigurasi `2-of-3`, `3-of-5`, `5-of-7` × 3 ulangan), `experiment_summary.csv` (**30 baris**), `experiment_results.json`.
  - Seluruh 90 baris lulus `Hash SHA3 cocok = True`, `MSE rekonstruksi = 0.0`, seluruh kombinasi `t-of-n` berhasil, `< t` ditolak, dan share termodifikasi ditolak.
  - Grafik aktual di `antigravity_evidence/charts/`: `fig1_processing_time_mldsa65.png`, `fig2_size_expansion_comparison.png`, `fig3_peak_memory_mldsa65.png`.
  - Benchmark `signer.benchmark(rounds=30)`: `ML-DSA-65` (`Keygen 1.220 ms`, `Sign 0.340 ms`, `Verify 0.092 ms`, `sig 3309 B`) vs `ECDSA-P256` (`Keygen 1.311 ms`, `Sign 0.056 ms`, `Verify 0.077 ms`, `sig 71 B`).

---

## 8. Keterbatasan & Hal yang Belum Teruji Otomatis
1. **UI Browser & AppTest:** HTTP `http://localhost:8501` merespons `200 OK`, namun `AppTest` (`streamlit 1.67.0` di Windows) mengalami hang dan browser automation Chrome gagal karena `DevToolsActivePort` tidak aktif. Interaksi klik-per-klik pada 14 halaman belum teruji otomatis dan perlu pemeriksaan manual di browser.
2. **Immutability SQLite:** File `capstone.db` lokal dapat diubah jika penyerang memiliki akses tulis langsung ke sistem file, namun manipulasi pada `batches`, `evidence`, `custody_log`, dan ciphertext terdeteksi oleh `audit.verify_batch()` dan `audit.verify_chain()`.
3. **Kriptografi & Distribusi:** Direktori share bawaan berada pada satu host kecuali diarahkan via `JEJAKBUKTI_SHARE{1,2,3}_DIR`; paket share lokal ditandatangani tetapi belum dienkripsi-at-rest per kustodian; tidak ada Feldman/Pedersen VSS, Proactive Secret Sharing, maupun Trusted Timestamp Authority (TSA).


---

## 9. Pemetaan Fitur Proyek Awal (`capstone_app`) ke Implementasi Terbaru
Seluruh fitur fondasi tetap dipertahankan dan diperluas:
- **Dipertahankan:** Login & keystore terenkripsi (`core/db.py`), registrasi batch, `SHA3-256`, `Merkle Tree` & `Merkle Proof` (`core/merkle.py`), `Hash Chain` (`core/audit.py`), serah-terima (`core/service.py`), `Segel & Pemulihan` (`core/seal.py`), `Simulasi Serangan` (`core/demo_attack.py`), dan `Benchmark Tanda Tangan` (`core/signer.py`).
- **Diperluas / Diintegrasikan:** Enkripsi vault `AES-256-GCM` + `AAD`, pembagian DEK `Shamir 2-of-3` (`core/vault_crypto.py`), `Pengelolaan Share Vault`, `Checkpoint Audit` (`core/checkpoint.py`), `Eksperimen 10 Payload` (`core/experiment.py`), dan aktivasi `ML-DSA-65` via `liboqs` (`oqs.dll` di `.venv\Scripts\`).

---

## 10. Pembagian Peran Hash (`SHA3-256` vs `SHA-256`)
- **`SHA3-256` (`core/hashing.py: sha3_hex`):** Digunakan untuk seluruh digest integritas aplikasi: hash plaintext & ciphertext bukti, leaf & internal node `Merkle Tree`, hash kanonis `custody_log` (`Hash Chain`), checksum `SS2` (`core/sharing.py`), dan fingerprint `Checkpoint`.
- **`SHA-256` (`cryptography` / `signer.py`):** Hanya digunakan secara internal oleh fallback klasik `ECDSA-P256` (`ec.ECDSA(hashes.SHA256())` pada `core/signer.py`).

---

## 11. Akun Demo Lokal & Cara Bootstrap Database Baru
Pada database demonstrasi lokal (`data/capstone.db`, **tidak** disertakan di ZIP final), tersedia 4 akun aktif dengan algoritma `ML-DSA-65`:
1. `admin_demo` (`OFC-C15252`, `ADMIN`)
2. `petugas_a_demo` (`OFC-97735A`, `PETUGAS`)
3. `petugas_b_demo` (`OFC-DAA450`, `PETUGAS`)
4. `auditor_demo` (`OFC-91D3A0`, `AUDITOR`)

**Cara membuat ulang pada database baru:** Jalankan aplikasi (`python -m streamlit run app.py`), buka halaman **Petugas**, buat akun `ADMIN` pertama (bootstrap), login sebagai `ADMIN`, lalu buat akun `PETUGAS` A, `PETUGAS` B, dan `AUDITOR`.

---

## 12. Hal yang Perlu Disesuaikan Claude pada Laporan Lama
1. Pastikan judul konsisten: *“Sistem Rantai Penguasaan Bukti Digital dengan Kriptografi Pasca Kuantum dan Audit Terverifikasi Berbasis Pohon Merkle”*.
2. Gunakan angka aktual `ML-DSA-65` (90 baris eksperimen, 30 ringkasan) sebagai hasil utama dan `ECDSA-P256` sebagai pembanding fallback.
3. Catat jumlah tes unik yang benar: **70 test** (bukan 140).
4. Nyatakan secara jujur keterbatasan `AppTest` (hang di Windows), browser automation (`DevToolsActivePort` tidak aktif), dan batas immutability SQLite lokal.
