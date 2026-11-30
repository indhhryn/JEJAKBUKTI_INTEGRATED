@echo off
setlocal
cd /d "%~dp0"
echo ================================================
echo JEJAKBUKTI - Secure Digital Evidence Testbed
echo ================================================
where python >nul 2>nul
if errorlevel 1 (
  echo Python tidak ditemukan. Instal Python 3.10 atau lebih baru dan aktifkan PATH.
  pause
  exit /b 1
)
python -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)"
if errorlevel 1 (
  echo Versi Python harus 3.10 atau lebih baru.
  pause
  exit /b 1
)
if not exist ".venv\Scripts\python.exe" (
  echo Membuat virtual environment...
  python -m venv .venv
  if errorlevel 1 goto :error
)
call ".venv\Scripts\activate.bat"
python -m pip install --upgrade pip
if errorlevel 1 goto :error
python -m pip install -r requirements.txt
if errorlevel 1 goto :error
echo.
echo Aplikasi berjalan di http://localhost:8501
echo Hentikan dengan Ctrl+C.
python -m streamlit run app.py
if errorlevel 1 goto :error
goto :eof
:error
echo.
echo Terjadi kesalahan saat menyiapkan atau menjalankan aplikasi.
echo Periksa koneksi internet, instalasi Python, dan pesan error di atas.
pause
exit /b 1
