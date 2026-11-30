# Outline Presentasi JEJAKBUKTI

Susun slide sesuai waktu presentasi dari dosen. Hasil angka wajib berasal dari run aplikasi di laptop kelompok.

1. **Judul dan anggota kelompok** — JEJAKBUKTI, mata kuliah, tiga anggota.
2. **Latar belakang** — risiko perubahan, kehilangan, kebocoran, dan pemalsuan bukti digital.
3. **Masalah dan tujuan** — integritas, kerahasiaan, otentikasi petugas, dan jejak custody.
4. **Dua metode pilihan** — Kriptografi + Secret Sharing. Tegaskan bahwa SHA3, AES-GCM, digital signature, Merkle dan hash chain adalah komponen kriptografi, bukan metode kategori ketiga.
5. **Arsitektur aplikasi** — Streamlit, SQLite, encrypted vault, tiga paket kustodian, segel cadangan, audit log, checkpoint.
6. **Proses registrasi** — SHA3-256 plaintext → AES-256-GCM → Shamir 2-of-3 → tanda tangan share dan manifest.
7. **Proses verifikasi/pemulihan** — dua share valid → rekonstruksi DEK → dekripsi → hash/Merkle Root → status audit.
8. **Demo fitur utama** — petugas, upload, transfer, verifikasi, Riwayat Custody, Merkle Proof, checkpoint.
9. **Secret Sharing** — tunjukkan dua share dapat memulihkan dan satu share ditolak; tunjukkan integritas tanda tangan paket.
10. **Uji keamanan dan recovery** — simulasi manipulasi, deteksi, Segel & Pemulihan, audit ulang.
11. **Rancangan evaluasi 10 payload** — ukuran 1 KB sampai 10 MB dan definisi metrik sesuai PPT.
12. **Hasil pengujian aktual** — tabel/grafik CSV dari aplikasi: hash, MSE, entropi, korelasi, ekspansi, waktu, memori.
13. **Pembahasan dan batasan** — peran k/n, local custody folder, ECDSA fallback vs ML-DSA, checkpoint eksternal, status prototipe.
14. **Kesimpulan, kontribusi, referensi** — simpulan berdasarkan hasil; jelaskan kontribusi 3 anggota; cantumkan referensi.
