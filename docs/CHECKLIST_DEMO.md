# Checklist Demo dan Pengumpulan JEJAKBUKTI

## A. Persiapan
- [ ] Ekstrak ZIP ke folder lokal yang dapat ditulis.
- [ ] Jalankan `RUN_JEJAKBUKTI.bat` (Windows) atau `./run.sh` (Linux/macOS).
- [ ] Pastikan aplikasi terbuka pada `http://localhost:8501`.
- [ ] Buat akun ADMIN pertama di halaman Petugas.
- [ ] Buat akun PETUGAS dan AUDITOR untuk menguji kontrol peran.
- [ ] Catat algoritma tanda tangan yang aktif; ECDSA-P256 bukan pascakuantum.

## B. Demo aplikasi teman (fitur dasar tetap ada)
- [ ] Dasbor.
- [ ] Petugas dan role access.
- [ ] Unggah Bukti dan registrasi batch.
- [ ] Serah-Terima / tindakan custody.
- [ ] Verifikasi batch, audit log chain, audit menyeluruh.
- [ ] Merkle Proof dan Riwayat Custody.
- [ ] Segel & Pemulihan (buat segel, validasi share, pulihkan ke vault).
- [ ] Simulasi serangan dan Pulihkan semua.
- [ ] Benchmark tanda tangan.

## C. Demo integrasi/inovasi
- [ ] Tunjukkan bahwa file yang tersimpan di vault berbentuk ciphertext `.jbe`.
- [ ] Tunjukkan tiga paket share vault bertanda tangan digital.
- [ ] Tunjukkan bahwa dua share valid membuka vault dan satu share tidak cukup.
- [ ] Tunjukkan ekspor/impor paket share serta verifikasi tanda tangannya.
- [ ] Tunjukkan checkpoint audit dan verifikasi paket eksternal dengan fingerprint.
- [ ] Tunjukkan proof inklusi peristiwa dalam checkpoint.
- [ ] Tunjukkan pemulihan vault terenkripsi dari segel termasuk bila paket share vault lokal hilang.

## D. Evaluasi wajib dari PPT Pertemuan 7
- [ ] Jalankan eksperimen 10 payload: 1 KB, 5 KB, 10 KB, 50 KB, 100 KB, 250 KB, 500 KB, 1 MB, 5 MB, 10 MB.
- [ ] Pastikan tabel mencatat hash cocok, MSE, entropi share, korelasi, uji satu share, ekspansi ukuran, waktu proses, dan peak memory.
- [ ] Pastikan grafik waktu proses dan ekspansi tampil.
- [ ] Unduh CSV dan JSON hasil aktual.
- [ ] Jalankan ulang pada laptop presentasi; gunakan hasil tersebut untuk laporan/slide.
- [ ] Ambil screenshot tabel dan grafik setelah run.

## E. Luaran
- [ ] Laporan: latar belakang, rancangan, implementasi, hasil pengujian, evaluasi, kesimpulan, referensi.
- [ ] Source code ZIP atau tautan repositori.
- [ ] Slide ringkasan rancangan, demo, dan hasil evaluasi.
- [ ] Identitas dan kontribusi tiga anggota.
- [ ] Kutip seluruh referensi dan pustaka pihak ketiga.

## F. Batasan yang harus disampaikan
- [ ] Default folder share terpisah secara logis tetapi masih berada di komputer yang sama.
- [ ] Paket share ditandatangani; distribusi fisik/terpisah tetap perlu dilakukan oleh operator.
- [ ] ECDSA-P256 adalah fallback klasik; klaim ML-DSA hanya bila benar-benar aktif.
- [ ] Fingerprint checkpoint harus dipercaya melalui saluran independen.
- [ ] Timestamp menggunakan jam lokal, bukan TSA.
- [ ] Aplikasi adalah prototipe akademik lokal, bukan layanan forensik produksi.

## Evaluasi lanjutan dari materi Pertemuan 11–12
- [ ] Jalankan mode lanjutan untuk 2-of-3, 3-of-5, dan 5-of-7.
- [ ] Gunakan minimal 3 ulangan per payload/konfigurasi; ekspor CSV detail dan CSV ringkasan.
- [ ] Periksa semua kombinasi t-dari-n berhasil merekonstruksi DEK.
- [ ] Pastikan k−1 share ditolak dan share termodifikasi tidak lolos verifikasi tanda tangan.
- [ ] Laporkan rerata dan simpangan baku waktu, memori, ekspansi, serta komunikasi.
- [ ] Jelaskan bahwa tanda tangan/komitmen share bukan VSS Feldman/Pedersen dan proactive refresh belum ada.
- [ ] Simpan share pada perangkat/media kustodian berbeda; uji prosedur recovery sebelum demo.
