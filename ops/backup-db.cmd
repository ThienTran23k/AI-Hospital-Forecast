@echo off
REM ============================================================
REM backup-db.cmd — pg_dump -Fc ra NGOAI repo + pg_restore -l xac minh (D-19)
REM Cach dung:  backup-db.cmd [db_name] [out_dir]
REM   mac dinh: db=hospital_forecast, out_dir=E:\Code\backups\Hospital_forecasting_db
REM Credential doc tu .env.migrate (hospital_migrate — owner) tai runtime,
REM password chi trong bo nho tien trinh — khong vao lenh/source/log (D-23).
REM ============================================================
setlocal
set "DB=%~1"
if "%DB%"=="" set "DB=hospital_forecast"
set "OUTDIR=%~2"
if "%OUTDIR%"=="" set "OUTDIR=E:\Code\backups\Hospital_forecasting_db"

set "PY=E:\Code\.venvs\hospital-forecasting-py312\Scripts\python.exe"
if not exist "%PY%" set "PY=python"

"%PY%" -I "%~dp0pg_tool.py" backup "%DB%" "%OUTDIR%"
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
  echo [backup-db.cmd] THAT BAI rc=%RC%
  exit /b %RC%
)
echo [backup-db.cmd] Hoan tat.
exit /b 0
