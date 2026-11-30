# Changelog

## Integrated release

- Menggunakan ZIP teman versi terbaru sebagai fondasi dan mempertahankan seluruh 10 halaman fitur awal.
- Mengaktifkan AES-256-GCM untuk enkripsi berkas vault pada saat registrasi.
- Membagi DEK vault dengan Shamir 2-dari-3 dan menandatangani setiap paket share.
- Menambah ekspor/impor paket share dan pemeriksaan tanda tangan.
- Memperkuat validasi segel: tanda tangan segel, ciphertext, root, dan tanda tangan batch diperiksa sebelum pemulihan.
- Menambah jalur pemulihan vault terenkripsi dari segel cadangan, termasuk penerbitan ulang paket share vault.
- Menambah checkpoint audit Merkle bertanda tangan dan proof inklusi.
- Menambah eksperimen 10 payload lengkap dengan CSV/JSON dan metrik sesuai pasangan metode.
- Menambah pemetaan PPT, template laporan, outline presentasi, checklist demo, dan catatan verifikasi build.

## Final evaluation/report revision — 28 November 2026

- Mengoptimalkan medan Shamir ke prima 257-bit `2^256 + 297` untuk secret 256-bit; format share SS2 menyimpan elemen y 33 byte.
- Memperluas evaluasi menjadi 2-of-3, 3-of-5, dan 5-of-7; seluruh kombinasi t-dari-n, pengujian k−1, modifikasi share, lima ulangan, mean/SD, statistik entropy/korelasi, ekspansi ukuran, waktu, dan memori.
- Menambahkan pengujian nonce unik AES-GCM dalam batch dan mengembalikan ciphertext vault asli secara bit-per-bit melalui jalur pemulihan segel.
- Menyertakan laporan teknis lengkap 24 halaman dalam DOCX dan PDF pada folder `docs/`.
- Verifikasi final: compileall lulus; 62 tes pytest dan 62 tes unittest lulus pada source dan ZIP hasil ekstraksi.
- Batas yang masih ada didokumentasikan secara eksplisit: UI browser belum smoke-tested di lingkungan pembuat ZIP; ECDSA-P256 aktif pada run contoh; VSS formal dan proactive refresh belum diimplementasikan; distribusi share fisik tetap manual.
