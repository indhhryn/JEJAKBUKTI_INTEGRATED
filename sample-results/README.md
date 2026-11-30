# Hasil Eksperimen Contoh JEJAKBUKTI

Folder ini memuat keluaran pengujian pipeline. Payload yang digunakan bersifat sintetis/acak (`os.urandom`), bukan barang bukti nyata.

## Run 10 payload dasar
`10_payload_sample.csv` dan `10_payload_sample.json` adalah contoh format hasil pengukuran dasar 2-of-3 dari proses penyusunan paket. Angkanya bukan hasil perangkat kelompok.

## Run evaluasi lanjutan 28 November 2026
`parameter_sweep_actual_2026-11-28.csv` dan `.json` memuat 150 percobaan: 10 ukuran payload × 3 konfigurasi Shamir (2-of-3, 3-of-5, 5-of-7) × 5 ulangan. `parameter_sweep_summary_actual_2026-11-28.csv` berisi ringkasan rerata dan simpangan baku. Medan Shamir yang digunakan pada paket final adalah prima 257-bit `p=2^256+297`; elemen nilai share membutuhkan 33 byte untuk secret 32 byte (efisiensi elemen 96,97%, belum termasuk overhead paket). Pengukuran ini direkam pada Python 3.13.5 di Linux x86_64 pada lingkungan eksekusi pembuat paket, dengan ECDSA-P256 sebagai fallback karena liboqs/ML-DSA tidak tersedia.

Hasil aktual pasca-upgrade: seluruh 150 percobaan dan semua kombinasi t-dari-n berhasil; share di bawah ambang ditolak API, share termodifikasi ditolak tanda tangan, seluruh hash SHA3 cocok, dan MSE = 0. Waktu dan memori merupakan pengukuran lingkungan pembuat paket. Hasil yang teramati pada run tersebut: seluruh kombinasi threshold berhasil merekonstruksi kunci; jumlah share di bawah ambang ditolak; share yang dimodifikasi tidak lolos verifikasi tanda tangan; hash SHA3 hasil dekripsi cocok; MSE rekonstruksi 0. Ini adalah hasil lingkungan pengujian saat itu, bukan jaminan performa perangkat lain.

**Wajib untuk laporan kelompok:** jalankan ulang mode evaluasi lanjutan pada laptop presentasi (disarankan minimal 3 ulangan), simpan CSV/JSON baru, dan gunakan hasil aktual tersebut sebagai hasil utama laporan. Jangan menyebut ECDSA-P256 sebagai post-quantum.
