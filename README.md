# JEJAKBUKTI — Secure Digital Evidence & Secret Sharing Testbed

Purwarupa akademik untuk mata kuliah **Kriptografi & Keamanan Data**. Aplikasi ini menggabungkan tepat dua metode tugas: **Kriptografi** dan **Secret Sharing**. Implementasi memakai Python, Streamlit, SQLite, AES-256-GCM, SHA3-256, tanda tangan digital, Merkle Tree, Hash Chain, dan Shamir Secret Sharing.

> **Penting:** aplikasi ini adalah testbed/prototipe akademik lokal, bukan sistem forensik produksi atau sertifikasi hukum. Hasil benchmark di `sample-results/` merupakan pengukuran pada lingkungan pembuat ZIP. Jalankan ulang eksperimen di perangkat kelompok dan gunakan hasil aktual perangkat tersebut pada laporan.

## 1. Menjalankan aplikasi

### Windows

1. Ekstrak seluruh ZIP.
2. Pasang Python 3.10 atau lebih baru dan aktifkan opsi **Add Python to PATH**.
3. Klik dua kali `RUN_JEJAKBUKTI.bat`.
4. Tunggu pemasangan dependensi pertama selesai; aplikasi berjalan di `http://localhost:8501`.
5. Buka halaman **Petugas**, buat akun ADMIN pertama, lalu masuk.

### Linux / macOS

```bash
chmod +x run.sh
./run.sh
```

Lalu buka `http://localhost:8501`.

### Menjalankan manual

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# Linux/macOS: source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

### Menjalankan pengujian otomatis

Windows: klik `RUN_TESTS.bat`. Semua platform:

```bash
python -m unittest discover -v
# Alternatif bila pytest terpasang:
pytest -v
```

## 2. Fitur aplikasi

Fondasi halaman dan alur utama dari ZIP teman tetap dipertahankan, kemudian diintegrasikan dengan modul enkripsi vault, share bertanda tangan, checkpoint audit, dan eksperimen:

1. **Dasbor** — ringkasan batch, bukti, petugas, dan aktivitas.
2. **Petugas** — pembuatan akun awal, autentikasi, serta peran Admin/Petugas/Auditor.
3. **Unggah Bukti** — registrasi batch, SHA3-256, manifest, Merkle Root, tanda tangan digital, enkripsi berkas vault, dan pembuatan share kunci.
4. **Serah-Terima / Custody** — pencatatan perpindahan penguasaan dengan hash chain dan tanda tangan petugas.
5. **Verifikasi** — pemeriksaan tanda tangan, manifest, Merkle Root, ciphertext AES-GCM, dekripsi, hash plaintext, dan status share.
6. **Merkle Proof** — pembuktian keanggotaan suatu berkas terhadap Merkle Root.
7. **Riwayat Custody** — penelusuran rangkaian peristiwa dan pemeriksaan hash chain.
8. **Segel & Pemulihan** — pembuatan salinan cadangan terenkripsi AES-256-GCM, pembagian kunci dengan Shamir k-dari-n, validasi paket share, dan pemulihan arsip ke vault.
9. **Simulasi Serangan** — demonstrasi perubahan/penghapusan berkas dan manipulasi data audit; tersedia pemulihan untuk skenario demonstrasi.
10. **Benchmark Tanda Tangan** — membandingkan performa algoritma tanda tangan yang tersedia pada komputer.
11. **Pengelolaan Share Vault** — pemeriksaan, ekspor, dan impor paket share vault yang tanda tangannya diverifikasi.
12. **Checkpoint Audit** — membuat checkpoint tanda tangan atas rangkaian hash peristiwa, mengekspor paket, memverifikasi paket eksternal dengan fingerprint tepercaya, dan memeriksa proof inklusi.
13. **Eksperimen 10 Payload** — pengujian payload 1 KB sampai 10 MB; pembandingan 2-of-3, 3-of-5, 5-of-7; seluruh kombinasi t-dari-n; pengulangan, rerata/simpangan baku, tabel/grafik, dan ekspor CSV/JSON.
14. **Dokumentasi** — petunjuk penggunaan dan ringkasan metode/parameter.

## 3. Rancangan metode

### A. Kriptografi

- **AES-256-GCM** mengenkripsi data bukti sebelum disimpan ke vault. Setiap batch memperoleh Data Encryption Key (DEK) acak 256-bit. Nonce dan ciphertext disimpan bersama metadata yang diperlukan untuk verifikasi/dekripsi; AAD mengikat ciphertext pada ID batch dan ID bukti.
- **SHA3-256** menghitung hash plaintext sebagai identitas/integrity leaf. Hash ciphertext juga diperiksa sebelum dekripsi.
- **Merkle Tree** menggabungkan hash bukti menjadi Merkle Root dan mendukung Merkle Proof.
- **Tanda tangan digital** melindungi manifest, log custody, paket share, dan checkpoint. Aplikasi menggunakan ML-DSA bila `liboqs` beserta mekanismenya tersedia; jika tidak, aplikasi menggunakan ECDSA P-256 sebagai fallback klasik.

### B. Secret Sharing

- Kunci AES (DEK) dipecah memakai **Shamir Secret Sharing** pada medan prima 257-bit `p = 2^256 + 297`; representasi elemen nilai share adalah 33 byte.
- Untuk vault utama, konfigurasi bawaan adalah **2-dari-3**: minimal dua share valid diperlukan untuk merekonstruksi DEK. Shamir menggunakan medan prima `p = 2^256 + 297`, lebih besar daripada setiap integer 32-byte; nilai elemen share memerlukan 33 byte (efisiensi elemen `32/33 ≈ 96,97%`, belum termasuk koordinat, metadata, checksum, dan tanda tangan paket).
- Masing-masing share vault ditempatkan dalam paket JSON dan ditandatangani oleh petugas pembuat batch. Tanda tangan dan parameter share diperiksa sebelum share digunakan.
- Fitur **Segel & Pemulihan** milik fondasi teman tetap ada dengan parameter k-dari-n yang dapat dipilih pada UI. Bagian kunci segel ditampilkan untuk diunduh/didistribusikan oleh operator; sistem menyimpan komitmen share, bukan teks share segel mentah.

AES, SHA3, tanda tangan digital, Merkle Tree, dan Hash Chain adalah komponen dalam metode Kriptografi. Shamir adalah metode kedua, Secret Sharing. Jadi proyek tetap menggunakan **dua metode**, bukan empat atau tiga metode.

## 4. Pengelolaan share dan pemulihan

### Share vault utama

Tiga direktori default berada di `data/share_vault/custodian_1`, `custodian_2`, dan `custodian_3`. Ini adalah pemisahan logis, **bukan** pemisahan perangkat secara otomatis. Untuk distribusi yang lebih baik, arahkan setiap direktori ke media/perangkat terpisah dengan environment variable:

- `JEJAKBUKTI_SHARE1_DIR`
- `JEJAKBUKTI_SHARE2_DIR`
- `JEJAKBUKTI_SHARE3_DIR`

Contoh PowerShell sebelum menjalankan aplikasi:

```powershell
$env:JEJAKBUKTI_SHARE1_DIR = "E:\\Custodian1"
$env:JEJAKBUKTI_SHARE2_DIR = "F:\\Custodian2"
$env:JEJAKBUKTI_SHARE3_DIR = "G:\\Custodian3"
python -m streamlit run app.py
```

Jaga agar setidaknya dua paket tersedia pada kustodian yang berbeda. Jangan mengirim seluruh share ke satu orang atau menyimpan semuanya pada media yang sama bila skenario demonstrasi mengklaim distribusi independen.

### Segel cadangan

Pembuatan segel merupakan tindakan manual dari halaman **Segel & Pemulihan**, bukan otomatis pada setiap serah-terima. Arsip segel dienkripsi; share segelnya harus diunduh dan dijaga oleh kustodian. Dalam versi integrasi ini, arsip segel terenkripsi memuat plaintext untuk verifikasi Merkle, ciphertext vault asli untuk restore bit-per-bit, serta metadata kunci vault yang dilindungi enkripsi segel. Pemulihan dapat menerbitkan ulang paket share vault jika seluruh paket share vault lokal hilang. Ciphertext cadangan diperiksa hash dan autentikasi GCM serta dicocokkan dengan plaintext sebelum disalin ke vault. Pemulihan hanya berhasil jika segel lolos verifikasi dan ambang share segel terpenuhi.

## 5. Eksperimen wajib: 10 payload

Buka **Eksperimen 10 Payload** dan jalankan pengujian standar:

| No. | Ukuran payload |
|---:|---:|
| 1 | 1 KB |
| 2 | 5 KB |
| 3 | 10 KB |
| 4 | 50 KB |
| 5 | 100 KB |
| 6 | 250 KB |
| 7 | 500 KB |
| 8 | 1 MB |
| 9 | 5 MB |
| 10 | 10 MB |

Mode evaluasi lanjutan secara default membandingkan 2-of-3, 3-of-5, dan 5-of-7, mengulang tiap kombinasi (default antarmuka 3 kali), dan menguji seluruh himpunan t-share untuk tiap payload. Ringkasan menyertakan rerata dan simpangan baku.

Metrik yang dicatat:

- Kecocokan hash SHA3-256 setelah dekripsi.
- MSE rekonstruksi plaintext (target hasil identik adalah **0**).
- Entropi empiris nilai share dan korelasi pasangan share.
- Uji ambang: jumlah share di bawah t ditolak API; seluruh kombinasi t-dari-n diuji untuk konfigurasi terpilih. Ini uji kebenaran implementasi, bukan bukti bahwa t−1 share tidak membawa informasi.
- Ekspansi ukuran setelah ciphertext dan tiga paket share bertanda tangan dihitung.
- Waktu enkripsi, split, tanda tangan share, rekonstruksi, dan dekripsi.
- Peak memory yang diamati `tracemalloc` selama pengukuran.

Eksperimen menyajikan tabel dan grafik; hasil dapat diekspor sebagai CSV dan JSON. Uji satu share menunjukkan bahwa implementasi menolak input di bawah ambang. Klaim bahwa Shamir memiliki sifat *perfect secrecy* berasal dari sifat matematis skema Shamir dengan asumsi yang sesuai, bukan hanya dari uji empiris tersebut. Entropi/korelasi yang ditampilkan juga merupakan statistik empiris representasi byte nilai share, bukan bukti formal keamanan.

`sample-results/` berisi contoh keluaran yang dihasilkan saat paket ini disiapkan. **Jalankan ulang pada laptop kelompok** dan gunakan angka hasil aktual kelompok untuk laporan serta presentasi.

## 6. Dokumentasi pengumpulan

- `docs/MAPPING_PPT_PERTEMUAN_7.md` — pemetaan fitur ke instruksi tugas.
- `docs/CHECKLIST_DEMO.md` — checklist demo dan pengumpulan.
- `docs/LAPORAN_Teknis_JEJAKBUKTI_Final.docx` dan `.pdf` — laporan teknis lengkap 24 halaman A4, termasuk metodologi, hasil, matriks pemenuhan PPT, keterbatasan, dan daftar pustaka. Isi identitas kelompok dan ganti angka/screenshot dengan hasil laptop kelompok sebelum pengumpulan.
- `docs/TEMPLATE_LAPORAN_TUGAS_AKHIR.md` — template kerangka alternatif bila dosen meminta format berbeda.
- `docs/OUTLINE_PRESENTASI.md` — outline bahan presentasi (bukan file PPTX final).

Jangan mengarang hasil. Cantumkan konfigurasi komputer, versi Python/dependensi, algoritma tanda tangan aktif, tabel hasil eksperimen aktual, screenshot, dan sumber pustaka yang benar-benar digunakan.

## 7. Batasan keamanan dan interpretasi

1. Direktori share default hanya terpisah secara logis. Pemisahan kustodian fisik membutuhkan media/perangkat dan distribusi manual.
2. Jika `liboqs`/ML-DSA tidak tersedia, tanda tangan menggunakan **ECDSA P-256**, yang merupakan algoritma klasik dan **bukan** post-quantum. Catat algoritma yang benar-benar aktif saat demo.
3. Kunci publik petugas disimpan di basis data aplikasi. Untuk verifikasi lintas perangkat, fingerprint/akar kepercayaan harus dicatat melalui saluran independen.
4. Checkpoint audit baru berguna sebagai jangkar eksternal bila file checkpoint/fingerprint disimpan oleh pihak atau media terpisah yang dipercaya.
5. Timestamp berasal dari jam lokal komputer, bukan Trusted Timestamp Authority (TSA).
6. Segel dibuat manual; share segel ditampilkan untuk didistribusikan operator dan tidak diarsipkan mentah oleh sistem.
7. Eksperimen memakai payload sintetis acak untuk mengurangi bias kompresi. Angka waktu dan memori dipengaruhi spesifikasi perangkat, beban sistem, versi Python, dan algoritma tanda tangan.
8. Simulasi serangan hanya untuk pengujian terkontrol di lingkungan demo. Jangan gunakan data bukti nyata yang sensitif.
9. Format paket share Shamir menggunakan versi `SS2` setelah optimasi medan 257-bit. Paket `SS1` dari build pengembangan terdahulu tidak kompatibel; jangan mencampur paket dari versi berbeda. Karena ZIP tidak memuat database/data lama, akun dan bukti dibuat ulang setelah ekstraksi.
10. Aplikasi adalah prototipe lokal: belum menyediakan deployment multi-user terdistribusi, TLS/HTTPS, layanan waktu tepercaya, hardware security module, atau audit keamanan independen.

---

**Nama aplikasi:** JEJAKBUKTI — Secure Digital Evidence & Secret Sharing Testbed  
**Metode tugas:** Kriptografi + Secret Sharing
