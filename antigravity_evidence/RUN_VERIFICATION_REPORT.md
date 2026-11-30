# Laporan Verifikasi Eksekusi Final — JEJAKBUKTI (ML-DSA-65 Aktif)

**Tanggal:** 2026-11-28  
**Direktori Proyek:** `E:\KRIPTO\JEJAKBUKTI_FINAL\JEJAKBUKTI_INTEGRATED`

## 1. Status Aktivasi Post-Quantum (`liboqs` / `ML-DSA-65`)
- **Pemasangan `liboqs`:** Berhasil di-build sebagai shared library (`liboqs.dll` / `oqs.dll`) dari repositori resmi `open-quantum-safe/liboqs` menggunakan CMake 3.28.1, Ninja 1.11.1, dan GCC 13.2.0 (MSYS2 UCRT64), lalu disalin ke `.venv\Scripts\`.
- **`liboqs-python`:** Terpasang versi `0.16.0.2` di `.venv`.
- **Perubahan Source Code Minimal:** `core/signer.py` diperbarui (+9 baris) untuk menambahkan direktori `.venv\Scripts` ke `PATH` / `os.add_dll_directory` sebelum `import oqs` agar `oqs.dll` otomatis termuat.
- **Algoritma Tanda Tangan Aktif:** `ML-DSA-65` (`available_algorithms`: `['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'ECDSA-P256']`).

## 2. Hasil Pengujian Otomatis (`ML-DSA-65` Aktif)
- `python -m compileall -q core tests app.py`: **LULUS** (exit code 0)
- `pytest -v`: **62 lulus, 0 gagal, 0 skipped**
- `python -m unittest discover -v`: **62 lulus, 0 gagal, 0 skipped** (15.545s)
- Seluruh 7 alur utama (registrasi bukti, 2-of-3 vault share, chain of custody, verifikasi/Merkle Proof/checkpoint, segel & pemulihan, simulasi serangan, eksperimen 10 payload) lulus menggunakan `ML-DSA-65`.

## 3. Hasil Eksperimen 10 Payload
- **Utama (`ML-DSA-65`):** `experiment_results.csv` (90 baris), `experiment_summary.csv` (30 ringkasan), `experiment_results.json`. Seluruh 90 baris lulus `Hash SHA3 cocok = True`, `MSE = 0.0`, seluruh kombinasi t-dari-n berhasil, `< t` ditolak, dan share termodifikasi ditolak.
- **Pembanding Fallback (`ECDSA-P256`):** Dipertahankan di `experiment_results_ecdsa_fallback.csv`, `experiment_summary_ecdsa_fallback.csv`, `experiment_results_ecdsa_fallback.json`.
- **Grafik Aktual:** Tersedia di `antigravity_evidence/charts/` (`fig1_processing_time_mldsa65.png`, `fig2_size_expansion_comparison.png`, `fig3_peak_memory_mldsa65.png`).

## 4. Status Server & Screenshot
- Server Streamlit aktif di `http://localhost:8501` dengan `ML-DSA-65`.
- Screenshot UI browser belum dapat diambil otomatis karena Chrome remote debugging (`DevToolsActivePort`) tidak aktif dan Edge headless tidak menyelesaikan snapshot WebSocket Streamlit.
