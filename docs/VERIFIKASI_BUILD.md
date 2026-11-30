# Catatan Verifikasi Build Paket JEJAKBUKTI — 28 November 2026

Dokumen ini mencatat pemeriksaan yang dilakukan pada source integrasi terbaru dan salinan ZIP yang diekstrak ulang.

## Fondasi dan kelengkapan fitur

- Fondasi kode/UI: ZIP teman versi terbaru (`capstone_app (2).zip`).
- Seluruh sepuluh halaman/alur utama fondasi dipertahankan: Dasbor, Petugas, Unggah Bukti, Serah-Terima, Verifikasi, Merkle Proof, Riwayat Custody, Segel & Pemulihan, Simulasi Serangan, dan Benchmark Tanda Tangan.
- Ditambahkan empat halaman: Pengelolaan Share Vault, Checkpoint Audit, Eksperimen 10 Payload, dan Dokumentasi. Total 14 halaman.
- Modul tambahan yang diintegrasikan meliputi enkripsi vault AES-256-GCM, Shamir 2-of-3 untuk DEK vault, paket share bertanda tangan, audit checkpoint, dan pipeline evaluasi.
- Format share terbaru adalah SS2, dengan medan prima 257-bit `p = 2^256 + 297`; nilai elemen share menggunakan 33 byte untuk secret 32 byte. Paket SS1 dari build pengembangan sebelumnya tidak kompatibel.

## Hasil uji source dan ZIP bersih

- `python -m compileall -q .`: lulus.
- `python -m pytest -q`: **62 tes lulus**.
- `python -m unittest discover -q`: **62 tes lulus**.
- Pemeriksaan yang sama dijalankan kembali pada salinan hasil ekstraksi ZIP final: **62/62 pytest** dan **62/62 unittest**.
- `unzip -t` pada arsip final: tidak ada kesalahan integritas arsip.
- Pipeline benchmark menghasilkan 150 baris percobaan (10 ukuran payload × 3 konfigurasi × 5 ulangan), 30 kelompok ringkasan, dan 1.700 pemeriksaan kombinasi t-dari-n.
- Pada data run yang disertakan: seluruh kombinasi ambang yang diuji merekonstruksi secret, input di bawah ambang ditolak, paket share yang dimodifikasi ditolak oleh signature, hash SHA3 cocok 100%, dan MSE rekonstruksi = 0.

## Lingkungan benchmark contoh

- Python 3.13.5; Linux x86_64.
- `cryptography` 46.0.4; pandas 2.2.3; pytest 9.0.2.
- Algoritma tanda tangan yang aktif: ECDSA-P256.
- liboqs/ML-DSA tidak tersedia pada lingkungan pembuat ZIP, sehingga run contoh bukan hasil ML-DSA.
- File keluaran: `sample-results/parameter_sweep_actual_2026-11-28.csv`, `parameter_sweep_actual_2026-11-28.json`, dan `parameter_sweep_summary_actual_2026-11-28.csv`.
- Statistik entropy/korelasi merupakan ringkasan empiris dari 512 pembagian independen per konfigurasi dan ulangan (profil tersebut digunakan pada sepuluh payload untuk pasangan konfigurasi-ulangan yang sama); statistik ini bukan bukti formal perfect secrecy.
- Waktu dan peak memory `tracemalloc` merupakan pengukuran lingkungan pembuat ZIP, bukan angka universal. Ulangi pengujian di laptop demonstrasi.

## Batas verifikasi UI

Streamlit tidak terpasang pada lingkungan pembuat ZIP dan akses ke package index/PyPI tidak tersedia untuk pemasangan. Oleh karena itu, kompilasi, tes unit/integrasi, dan pipeline eksperimen dapat dijalankan, tetapi **smoke test browser/UI Streamlit belum dapat dinyatakan lulus** pada lingkungan ini. Skrip Windows/Linux akan memasang dependensi dari `requirements.txt` di komputer yang memiliki Python 3.10+ dan akses package index. Jalankan aplikasi dan periksa semua 14 halaman di laptop kelompok.

## Batas keamanan yang wajib diungkap

- Direktori share default terpisah secara logis tetapi berada pada komputer yang sama. Pemisahan fisik perlu dilakukan operator.
- Paket share vault ditandatangani, tetapi belum dienkripsi-at-rest dengan kunci kustodian individual.
- ECDSA-P256 adalah fallback klasik, bukan post-quantum. ML-DSA hanya aktif jika liboqs tersedia dan telah diverifikasi pada runtime.
- Tanda tangan/komitmen paket bukan implementasi formal Feldman/Pedersen VSS; proactive secret sharing dan robust error correction belum diimplementasikan.
- Rekonstruksi DEK terjadi di memori proses lokal, bukan MPC/threshold decryption.
- Checkpoint hanya menjadi jangkar independen bila file dan fingerprint disimpan melalui saluran terpisah.
- Timestamp memakai jam komputer; belum ada Trusted Timestamp Authority.
- Aplikasi adalah prototipe akademik lokal, bukan perangkat forensik tersertifikasi dan belum melewati audit keamanan independen.

## Tindakan kelompok sebelum pengumpulan

1. Isi identitas anggota, NIM, dosen, dan institusi di laporan.
2. Jalankan aplikasi di laptop dan lakukan smoke test seluruh halaman.
3. Jalankan ulang benchmark, simpan ekspor CSV/JSON, dan gunakan hasil aktual perangkat kelompok.
4. Ambil screenshot baru dari build SS2; gambar dalam `Dokumentasi/` merupakan arsip screenshot build lama.
5. Distribusikan share melalui media/perangkat terpisah pada demo.
6. Susun file PPTX presentasi final berdasarkan `docs/OUTLINE_PRESENTASI.md`; outline bukan slide final.
