# JEJAKBUKTI: Sistem Rantai Penguasaan Bukti Digital dengan Integrasi Kriptografi dan Secret Sharing

> Template ini mengikuti ketentuan PPT Pertemuan 7. Lengkapi identitas tim, lingkungan uji, screenshot, angka aktual, pembahasan, dan referensi. Jangan mengarang hasil pengukuran atau mengklaim fitur/algoritma yang tidak benar-benar dijalankan.

## Halaman awal
- Mata kuliah: Keamanan Data
- Dosen pengampu: [ISI]
- Kelompok: [ISI]
- Anggota 1, 2, 3: [ISI]
- Program studi / institusi / tahun: [ISI]

## Abstrak
[150–250 kata atau mengikuti ketentuan dosen.] Jelaskan masalah integritas dan kerahasiaan bukti digital, tujuan sistem JEJAKBUKTI, dua metode yang digabungkan (Kriptografi dan Secret Sharing), enkripsi AES-256-GCM, pembagian DEK dengan Shamir 2-dari-3, verifikasi custody, pengujian sekurang-kurangnya 10 payload, metrik evaluasi, dan temuan yang benar-benar diperoleh dari runtime.

**Kata kunci:** bukti digital, kriptografi, AES-256-GCM, Shamir Secret Sharing, chain of custody, Merkle Tree.

## 1. Pendahuluan
### 1.1 Latar belakang
Uraikan risiko perubahan, penghapusan, pemalsuan, kebocoran, dan hilangnya jejak perpindahan bukti digital. Jelaskan pentingnya kerahasiaan, integritas, autentikasi petugas, dan akuntabilitas custody.

### 1.2 Rumusan masalah
1. Bagaimana melindungi kerahasiaan bukti digital ketika disimpan?
2. Bagaimana mengurangi ketergantungan pada satu salinan kunci enkripsi?
3. Bagaimana membuktikan integritas dan keaslian tindakan custody?
4. Bagaimana mengukur ketepatan rekonstruksi, overhead ukuran, waktu proses, dan penggunaan memori pada payload berukuran berbeda?

### 1.3 Tujuan dan batasan
Sebutkan tujuan terukur. Tegaskan bahwa aplikasi merupakan prototipe akademik lokal, bukan sistem forensik tersertifikasi atau jaminan admissibility bukti di pengadilan.

## 2. Dasar teori
### 2.1 Kriptografi
Bahas SHA3-256, AES-256-GCM, tanda tangan digital, hash chain, dan Merkle Tree. Bedakan fungsi hash (integritas), enkripsi terautentikasi (kerahasiaan dan autentikasi ciphertext), serta tanda tangan digital (autentikasi/integritas pesan).

### 2.2 Secret Sharing
Jelaskan Shamir Secret Sharing pada medan prima \(p=2^{256}+297\) (prima 257-bit). Rahasia berupa DEK 256-bit dievaluasi pada polinomial acak dan dibagikan menjadi 3 share dengan ambang 2-of-3. Setiap dua share valid dapat merekonstruksi kunci; satu share ditolak oleh antarmuka rekonstruksi. Nilai elemen share adalah 33 byte, dibandingkan secret 32 byte; ini mendekati ukuran ideal untuk elemen y, tetapi paket lengkap tetap lebih besar karena koordinat dan metadata. Properti no-information untuk kurang dari \(k\) share merupakan jaminan matematis skema Shamir, bukan kesimpulan yang dapat dibuktikan hanya dari satu percobaan empiris.

### 2.3 Integrasi dua metode
**Tepat dua metode tugas yang dipilih: Kriptografi + Secret Sharing.** AES-256-GCM, SHA3-256, tanda tangan digital, hash chain, dan Merkle Tree adalah komponen/primitive dalam implementasi Kriptografi; bukan kategori metode tambahan dari daftar PPT.

## 3. Analisis kebutuhan dan rancangan
### 3.1 Kebutuhan fungsional
- Registrasi petugas dengan peran ADMIN, PETUGAS, dan AUDITOR.
- Registrasi satu atau banyak bukti ke dalam batch.
- Enkripsi setiap berkas vault dengan AES-256-GCM sebelum disimpan.
- Membagi DEK batch menggunakan Shamir 2-of-3.
- Menandatangani setiap paket share dan manifest batch.
- Mencatat serah-terima/tindakan dalam hash chain bertanda tangan.
- Verifikasi tanda tangan, manifest, Merkle Root, ciphertext, proses dekripsi, dan hash plaintext.
- Ekspor/impor paket share kustodian; pembuatan segel cadangan k-dari-n dan pemulihan.
- Merkle Proof, checkpoint audit eksternal, simulasi serangan, benchmark tanda tangan, serta eksperimen 10 payload.

### 3.2 Arsitektur sistem
[MASUKKAN DIAGRAM ARSITEKTUR. Tunjukkan UI Streamlit, service layer, SQLite, encrypted vault, tiga direktori kustodian, segel terenkripsi, audit/checkpoint.]

### 3.3 Alur registrasi bukti
1. Petugas memilih file dan mengisi ID kasus.
2. Sistem menghitung SHA3-256 setiap plaintext dan membangun Merkle Tree.
3. Sistem membuat DEK 256-bit acak.
4. Setiap file dienkripsi menggunakan AES-256-GCM. Nonce dan hash ciphertext dicatat dalam manifest yang ditandatangani; AAD mengikat batch dan evidence ID.
5. DEK dibagi menggunakan Shamir 2-of-3.
6. Setiap share dibungkus sebagai paket JSON dan ditandatangani digital oleh petugas pengunggah.
7. Ciphertext disimpan pada vault; paket share disimpan pada direktori kustodian 1, 2, dan 3.
8. Manifest, Merkle Root, dan tindakan registrasi ditandatangani/dimasukkan ke audit chain.

### 3.4 Alur verifikasi dan pemulihan
1. Sistem memeriksa tanda tangan setiap paket share yang tersedia.
2. Minimal dua share valid direkonstruksi menjadi DEK.
3. AES-GCM mendekripsi setiap ciphertext.
4. SHA3-256 plaintext hasil dekripsi dibandingkan dengan manifest dan Merkle Root.
5. Jika vault berubah/hilang, sistem dapat memulihkan dari segel cadangan setelah tanda tangan segel, ciphertext segel, dan Merkle Root batch diverifikasi.
6. Segel cadangan menyimpan salinan DEK vault di dalam arsip yang sudah dienkripsi; karena itu pemegang minimal \(k\) share segel dapat memulihkan file terenkripsi dan membangkitkan ulang distribusi paket share vault.

### 3.5 Pengelolaan kunci dan asumsi
Jelaskan siapa memegang setiap share dan di mana disimpan. Tiga folder bawaan berada pada komputer yang sama; itu hanya pemisahan logis, bukan kustodian independen secara fisik. Untuk distribusi sebenarnya, ekspor setiap paket dan tempatkan pada perangkat/media terpisah. Jelaskan pula prosedur backup dan penyimpanan minimal dua share vault serta minimal \(k\) share segel.

## 4. Implementasi
Uraikan Python, Streamlit, SQLite, cryptography, dan struktur modul. Jelaskan peran halaman: Dasbor, Petugas, Unggah Bukti, Pengelolaan Share Vault, Serah-Terima, Verifikasi, Merkle Proof, Checkpoint Audit, Riwayat Custody, Segel & Pemulihan, Simulasi Serangan, Eksperimen 10 Payload, Benchmark Tanda Tangan, Dokumentasi.

Lampirkan screenshot yang benar-benar diambil dari aplikasi kelompok. Catat versi Python dan dependensi.

**Catatan algoritma tanda tangan:** jika liboqs tidak tersedia, aplikasi menggunakan ECDSA-P256, yaitu algoritma klasik (bukan pascakuantum). Klaim ML-DSA hanya dibuat bila aplikasi benar-benar mendeteksi dan menjalankannya.

## 5. Metode pengujian dan evaluasi
### 5.1 Lingkungan pengujian
- OS dan versi: [ISI]
- CPU: [ISI]
- RAM: [ISI]
- Python dan versi: [ISI]
- Streamlit / cryptography / pandas: [ISI]
- Algoritma tanda tangan aktif: [ISI]
- Tanggal pengujian: [ISI]

### 5.2 Payload wajib
Jalankan 10 payload standar dengan ukuran berbeda:

| No. | Label | Ukuran |
|---:|---|---:|
| 1 | 1 KB | 1.024 B |
| 2 | 5 KB | 5.120 B |
| 3 | 10 KB | 10.240 B |
| 4 | 50 KB | 51.200 B |
| 5 | 100 KB | 102.400 B |
| 6 | 250 KB | 256.000 B |
| 7 | 500 KB | 512.000 B |
| 8 | 1 MB | 1.048.576 B |
| 9 | 5 MB | 5.242.880 B |
| 10 | 10 MB | 10.485.760 B |

Payload standar dibuat acak menggunakan `os.urandom`; mode evaluasi lanjutan menguji 2-of-3, 3-of-5, dan 5-of-7 dengan pengulangan. Jalankan ulang pada laptop kelompok untuk memperoleh pengukuran lingkungan presentasi. Payload milik kelompok juga dapat diunggah sebagai eksperimen tambahan.

### 5.3 Metrik wajib dan pendukung
1. **Hash reconstruction:** SHA3-256 plaintext awal dibandingkan dengan plaintext setelah dekripsi. Target: cocok.
2. **MSE rekonstruksi:** \(MSE=\frac{1}{N}\sum_{i=1}^{N}(P_i-R_i)^2\). Target: 0 karena hasil harus identik byte-per-byte.
3. **Entropi share:** \(H(X)=-\sum_x p(x)\log_2 p(x)\). Implementasi menghitung entropi empiris byte per posisi pada 512 nilai share dari sampel pembagian independen. Rata-rata bit/byte tidak boleh diartikan sebagai bukti formal perfect secrecy.
4. **Korelasi antarsaham:** Pearson correlation antar-peserta dihitung dari 512 percobaan pembagian independen per konfigurasi pada mode evaluasi lanjutan. Angka ini adalah indikator statistik empiris, bukan pembuktian formal independensi/kerahasiaan sempurna.
5. **Uji ambang \(k-1\):** fungsi rekonstruksi menolak jumlah share di bawah ambang. Evaluasi lanjutan menguji seluruh kombinasi t dari n (misalnya 10 kombinasi untuk 3-of-5 dan 21 kombinasi untuk 5-of-7), serta modifikasi share yang harus ditolak tanda tangan.
6. **Ekspansi ukuran:** bandingkan ukuran ciphertext + tiga paket share JSON bertanda tangan dengan payload awal. Jelaskan bahwa angka aplikasi belum memasukkan overhead filesystem/SQLite.
7. **Waktu proses:** enkripsi AES-GCM, split Shamir, tanda tangan tiga paket share, rekonstruksi, dan dekripsi.
8. **Penggunaan memori:** peak allocation dari `tracemalloc`; ini bukan RSS keseluruhan proses OS.

PSNR/SSIM tidak digunakan sebagai metrik utama karena proyek ini memproses payload umum melalui enkripsi dan rekonstruksi, bukan perubahan kualitas visual citra/audio. Untuk kombinasi Kriptografi + Secret Sharing pada PPT, hash/MSE rekonstruksi identik dan metrik share lebih relevan.

### 5.4 Tabel hasil eksperimen
Ekspor CSV/JSON dari halaman Eksperimen 10 Payload. Tempel hasil aktual ke tabel berikut atau lampirkan CSV lengkap:

**[TEMPEL TABEL HASIL PENGUKURAN AKTUAL]**

**[TEMPEL GRAFIK WAKTU PROSES DAN EKSPANSI UKURAN AKTUAL]**

### 5.5 Pengujian keamanan tambahan
Dokumentasikan hasil uji: perubahan byte ciphertext, penghapusan file, pertukaran ciphertext, perubahan Merkle Root, modifikasi manifest, edit/hapus log custody, share palsu, share duplikat, share kurang dari ambang, pemulihan segel, serta verifikasi paket checkpoint.

## 6. Pembahasan
Bahas tren waktu dan overhead terhadap ukuran payload, ketepatan rekonstruksi, hasil entropi/korelasi empiris, implikasi ambang 2-of-3, keberhasilan deteksi manipulasi, dan keterbatasan distribusi share pada konfigurasi lokal. Jangan menyatakan bahwa hasil entropy/correlation sampel membuktikan keamanan formal Shamir.

## 7. Kesimpulan dan pengembangan
Simpulkan berdasarkan hasil runtime aktual. Sebutkan apakah seluruh hash cocok dan MSE=0 pada seluruh ukuran. Pengembangan dapat meliputi custodian terdistribusi secara fisik, proteksi paket share dengan passphrase per pemegang, PKI, timestamp tepercaya, checkpoint eksternal berkala, dan pengujian beban lebih besar.

## Daftar pustaka
Gunakan format kutipan yang diminta dosen. Batasi referensi eksternal pada lima tahun terakhir (28 November 2021–28 November 2026), kecuali materi kuliah dosen yang menjadi acuan tugas. Daftar pustaka final ada di laporan teknis; jangan cantumkan sumber yang tidak benar-benar dirujuk.

## Lampiran
A. Source code / tautan repositori.
B. CSV/JSON hasil eksperimen aktual.
C. Screenshot aplikasi.
D. Hasil pengujian keamanan.
E. Pembagian kontribusi tiga anggota berdasarkan pekerjaan sebenarnya.
