# README LAPORAN AKADEMIK — JEJAKBUKTI

**Judul:** Sistem Rantai Penguasaan Bukti Digital dengan Kriptografi Pasca Kuantum dan Audit Terverifikasi Berbasis Pohon Merkle  
**Metode Terpilih:** Kriptografi + Secret Sharing  
**Algoritma Tanda Tangan Aktif:** `ML-DSA-65` (NIST FIPS 204 via `liboqs` + `liboqs-python 0.16.0.2`), dengan `ECDSA-P256` sebagai fallback klasik.

## Daftar File Output di `LAPORAN/`
1. `Laporan_JEJAKBUKTI_Final.docx` — Laporan akademik format A4, margin 3/3/4/3 cm, Times New Roman 12 pt, spasi 1,15, memuat tabel dan 3 grafik aktual dari eksperimen ML-DSA-65 vs ECDSA-P256.
2. `Laporan_JEJAKBUKTI_Final.pdf` — Versi PDF identik yang diekspor langsung dari `Laporan_JEJAKBUKTI_Final.docx` melalui Microsoft Word.
3. `Daftar_Referensi_Terverifikasi.xlsx` — 6 referensi akademik terverifikasi (rentang publikasi 2024–2025, format APA 7th Edition, dilengkapi DOI resmi).
4. `ketentuan laporan/Pertemuan 7 - Ketentuan Tugas Akhir Keamanan Data (1).pptx` — Dokumen ketentuan resmi dosen (tidak diubah).

## Catatan Kelengkapan yang Perlu Diisi Tim
- Halaman Cover & Lampiran D: isi nama anggota kelompok (3 orang), NIM, nama dosen pengampu, program studi/fakultas, dan institusi pada placeholder `[ISI ...]`.
- Screenshot UI: Server Streamlit aktif di `http://localhost:8501` (`200 OK`), namun screenshot browser otomatis belum dapat diambil karena Chrome remote debugging (`DevToolsActivePort`) tidak aktif; silakan tambahkan screenshot dari browser Anda apabila diperlukan.

