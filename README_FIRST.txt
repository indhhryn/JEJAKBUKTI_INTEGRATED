JEJAKBUKTI - PANDUAN CEPAT

WINDOWS
1. Ekstrak seluruh ZIP ke folder lokal.
2. Pastikan Python 3.10+ terpasang dan opsi Add Python to PATH dicentang.
3. Jalankan RUN_JEJAKBUKTI.bat.
4. Browser membuka http://localhost:8501.
5. Buka halaman Petugas, buat ADMIN pertama, lalu login.

LINUX / macOS
1. Ekstrak ZIP.
2. Jalankan chmod +x run.sh (bila diperlukan).
3. Jalankan ./run.sh.

ALUR DEMO MINIMAL
Petugas -> buat ADMIN -> Unggah Bukti -> simpan paket share -> Verifikasi -> Serah-Terima -> Merkle Proof -> Segel & Pemulihan -> Simulasi Serangan -> Eksperimen 10 Payload.

PENTING
- Simpan minimal 2 dari 3 paket share vault untuk setiap batch. Default folder kustodian berada di satu komputer; pisahkan secara fisik untuk demo distribusi yang benar.
- Simpan minimal k share segel (k/n) di tempat terpisah untuk pemulihan cadangan.
- ECDSA-P256 adalah algoritma tanda tangan klasik. ML-DSA hanya aktif jika liboqs tersedia.
- Jalankan menu Eksperimen 10 Payload di laptop kelompok dan ekspor CSV/JSON hasil aktual sebelum menyusun laporan.
- Data aplikasi ada di folder data/ setelah pertama kali dijalankan. Jangan hapus folder itu ketika aplikasi masih dibutuhkan.
