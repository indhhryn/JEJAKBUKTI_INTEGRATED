# Pemetaan Ketentuan PPT Pertemuan 7 ke Implementasi

| Ketentuan dosen | Implementasi pada JEJAKBUKTI | Cara menunjukkan |
|---|---|---|
| Kelompok 3 orang | Identitas anggota diisi pada laporan dan slide | Halaman awal dan slide pembuka |
| Tepat 2 metode dari 4 pilihan | Kriptografi + Secret Sharing | Jelaskan primitive AES-GCM/SHA3/tanda tangan/Merkle sebagai komponen Kriptografi, bukan metode ketiga |
| Program berjalan dan dapat didemo | Aplikasi Streamlit lokal | Jalankan `RUN_JEJAKBUKTI.bat` / `run.sh` |
| Minimal 10 payload dengan ukuran berbeda | Menu Eksperimen 10 Payload: 1 KB, 5 KB, 10 KB, 50 KB, 100 KB, 250 KB, 500 KB, 1 MB, 5 MB, 10 MB | Jalankan tombol eksperimen standar |
| Evaluasi kualitas | SHA3 cocok, MSE rekonstruksi, entropi dan korelasi seluruh pasangan share, threshold k-1, ekspansi, waktu, memori | Menu Eksperimen 10 Payload; unduh CSV/JSON |
| Tabel dan grafik hasil | Tabel detail per percobaan, ringkasan rerata/simpangan baku, grafik waktu dan ekspansi | Jalankan eksperimen pada laptop kelompok dan simpan ekspor hasil |
| Nilai tambah robustness/security | Simulasi serangan, verifikasi GCM/share, audit signature, seal recovery, checkpoint | Demo serangan dan recovery; audit hasil |
| Complexity/efisiensi | Waktu enkripsi/split/sign/reconstruct/decrypt dan peak traced memory | Kolom metrik dalam CSV |
| Source code | Folder proyek lengkap di ZIP | Serahkan ZIP/repository |
| Laporan | Disediakan sebagai `docs/LAPORAN_Teknis_JEJAKBUKTI_Final.docx` dan `.pdf` | Isi identitas, perbarui angka benchmark dan screenshot dengan hasil perangkat kelompok |
| Slide presentasi | Outline presentasi tersedia; file PPTX final belum disertakan | Susun dan lengkapi slide sesuai alokasi waktu |

## Catatan interpretasi metrik
- Hash plaintext setelah dekripsi harus cocok dengan hash payload awal.
- MSE rekonstruksi harus bernilai 0 untuk hasil yang identik.
- Entropi/korelasi yang diukur merupakan statistik empiris representasi byte share dari 512 pembagian independen per konfigurasi, bukan pembuktian matematis Shamir.
- Mode sweep menguji seluruh kombinasi t-dari-n dan menunjukkan fungsi rekonstruksi menolak input yang kurang dari ambang. Jelaskan pula dasar matematis Shamir dan jangan menyamakan uji program dengan pembuktian formal.
- Ekspansi ukuran menghitung ciphertext dan tiga paket share JSON bertanda tangan, tidak termasuk overhead filesystem, SQLite, atau backup tambahan.
- Data benchmark contoh yang disertakan adalah hasil run pada lingkungan pembuat ZIP; jalankan ulang pada perangkat kelompok untuk angka yang digunakan di laporan final.

## Pemetaan Materi Secret Sharing Pertemuan 11–12

| Konsep pada materi | Status di aplikasi/laporan | Batas interpretasi |
|---|---|---|
| Skema ambang (t,n) Shamir | Diimplementasikan pada segel dengan parameter 2 ≤ t ≤ n ≤ 10; vault utama memakai 2-of-3 | Pemilihan threshold harus mempertimbangkan n−t toleransi kehilangan dan t−1 batas share yang bocor |
| Dealer, share, rekonstruksi Lagrange | Diimplementasikan pada modul `core/sharing.py` | Rekonstruksi mengumpulkan kunci utuh di proses pemulihan |
| Kerahasiaan sempurna t−1 share | Sifat matematis Shamir dengan koefisien acak CSPRNG dan medan prima | Tidak dapat dibuktikan hanya dengan statistik entropi/korelasi empiris |
| Efisiensi share | Diukur: rahasia 32 byte, nilai share 33 byte pada medan 257-bit | Elemen y 33 byte untuk rahasia 32 byte (≈96,97% efisiensi elemen); paket lengkap lebih besar karena koordinat, parameter, checksum, metadata, dan tanda tangan |
| Komputasi dan komunikasi | Waktu split, rekonstruksi seluruh kombinasi, penandatanganan, dekripsi; ukuran paket dan komunikasi | Waktu bergantung perangkat, versi pustaka, dan algoritma tanda tangan |
| Verifiabilitas share | Tanda tangan paket dan komitmen hash mendeteksi modifikasi share | Bukan implementasi formal Feldman/Pedersen VSS; tidak membuktikan dealer jujur menghasilkan satu polinomial |
| Proactive secret sharing | Belum diimplementasikan | Dapat menjadi pengembangan lanjutan untuk refresh share berkala tanpa mengubah secret |
| Peserta hilang/rusak | Uji kombinasi t-dari-n, k−1, share palsu/termodifikasi, dan recovery dengan segel | Tahan kehilangan sesuai n−t; share rusak ditolak lewat checksum/komitmen/tanda tangan |
| Penyimpanan share terpisah/terenkripsi | Tersedia direktori kustodian yang dapat dipisah lewat environment; paket vault ditandatangani dan permission dibatasi | Folder default masih satu perangkat dan paket share lokal belum dienkripsi-at-rest dengan kunci kustodian individual |
