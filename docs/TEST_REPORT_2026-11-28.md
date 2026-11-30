# Catatan Verifikasi Build - 28 November 2026

## Uji otomatis
- `python -m compileall -q .`: lulus.
- `pytest -q`: 62 tes lulus pada build sebelum paket final. Setelah perubahan Shamir 257-bit dan pemulihan ciphertext asli, `pytest -q` lulus 62 tes.
- Lingkup tes: RBAC dan autentikasi, pembuatan batch, hash dan Merkle proof, tanda tangan, chain of custody, manipulasi dan penghapusan bukti/log, enkripsi vault, rekonstruksi Shamir, threshold subset, validasi paket share, segel dan restore, checkpoint, serta pipeline metrik.

## Evaluasi 10 payload dan variasi parameter
- 10 ukuran: 1 KB, 5 KB, 10 KB, 50 KB, 100 KB, 250 KB, 500 KB, 1 MB, 5 MB, dan 10 MB.
- Konfigurasi: 2-of-3, 3-of-5, 5-of-7.
- Ulangan benchmark aktual: 5 per ukuran dan konfigurasi.
- Total benchmark aktual: 150 baris percobaan dan 30 ringkasan grup.
- Pada run: semua kombinasi t-dari-n berhasil; k-1 ditolak oleh fungsi rekonstruksi; share termodifikasi ditolak tanda tangan; seluruh hash SHA3 cocok; MSE = 0.
- Lingkungan run: Python 3.13.5, Linux x86_64. Algoritma tanda tangan aktual: ECDSA-P256 (klasik), sebab liboqs tidak tersedia.
- Artefak data: `sample-results/parameter_sweep_actual_2026-11-28.csv`, `.json`, dan `parameter_sweep_summary_actual_2026-11-28.csv`. Hasil pasca-upgrade 257-bit, 33-byte field element, dan 5 ulangan: seluruh 150 baris lulus verifikasi hash, MSE, seluruh subset ambang, share-kurang, dan uji share termodifikasi.

## Batas verifikasi
Streamlit tidak terpasang dalam lingkungan pengujian saat ini dan akses instalasi PyPI tidak tersedia. Karena itu, pemeriksaan otomatis source dan modul telah dilakukan, tetapi smoke test browser/UI langsung belum dapat dinyatakan lulus dari lingkungan ini. Skrip Windows/Linux memasang dependensi saat dijalankan pada mesin dengan akses internet. Jalankan dan uji UI pada laptop kelompok sebelum presentasi.

## Batas fitur keamanan yang diungkapkan
- ML-DSA baru aktif jika liboqs terpasang; fallback ECDSA-P256 bukan post-quantum.
- Paket share vault ditandatangani, tetapi belum dienkripsi-at-rest dengan kunci individual kustodian.
- Tanda tangan dan komitmen hash share bukan implementasi formal Feldman/Pedersen VSS.
- Proactive secret sharing belum diimplementasikan.
- Direktori kustodian default berada pada satu perangkat kecuali dipisahkan melalui konfigurasi environment.
