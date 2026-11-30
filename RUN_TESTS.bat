@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  python -m venv .venv
  if errorlevel 1 goto :error
)
call ".venv\Scripts\activate.bat"
python -m pip install -r requirements.txt
if errorlevel 1 goto :error
python -m unittest discover -v
if errorlevel 1 goto :error
pause
goto :eof
:error
echo Pengujian gagal. Lihat pesan error di atas.
pause
exit /b 1
