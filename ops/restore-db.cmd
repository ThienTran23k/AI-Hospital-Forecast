@echo off
REM ============================================================
REM restore-db.cmd — khoi phuc dump vao DB chi dinh (D-20: dich tuong minh
REM qua --db; DB CHINH phai go ten xac nhan moi cho phep).
REM Cach dung:  restore-db.cmd --db <ten_db> <file.dump>
REM ============================================================
setlocal enabledelayedexpansion
REM Lưu dir của script TRƯỚC khi parse — shift làm %0 đổi thành arg đầu tiên
set "TOOLDIR=%~dp0"
set "DB="
set "FILE="
:parse
if "%~1"=="--db" (
  if "%~2"=="" goto :usage
  set "DB=%~2"
  shift
  shift
  goto :parse
)
if not "%~1"=="" (
  set "FILE=%~1"
  shift
  goto :parse
)
if "%DB%"=="" goto :usage
if "%FILE%"=="" goto :usage
if not exist "%FILE%" (
  echo [restore-db.cmd] Khong tim thay file: %FILE%
  exit /b 2
)

if /i "%DB%"=="hospital_forecast" (
  echo ============================================================
  echo  CANH BAO: dich la DB CHINH hospital_forecast.
  echo  Restore se GHI DE du lieu hien tai cua DB chinh.
  echo ============================================================
  set /p "CONF=Nhap chinh xac ten DB de xac nhan: "
  if /i not "!CONF!"=="hospital_forecast" (
    echo [restore-db.cmd] Da huy - xac nhan khong khop.
    exit /b 3
  )
)

set "PY=E:\Code\.venvs\hospital-forecasting-py312\Scripts\python.exe"
if not exist "%PY%" set "PY=python"

"%PY%" -I "%TOOLDIR%pg_tool.py" restore "%DB%" "%FILE%"
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
  echo [restore-db.cmd] THAT BAI rc=%RC%
  exit /b %RC%
)
echo [restore-db.cmd] Hoan tat. Kiem tra bang: psql -d %DB% -c "\dt"
exit /b 0

:usage
echo Cach dung: restore-db.cmd --db ^<ten_db^> ^<file.dump^>
echo Vi du:     restore-db.cmd --db hospital_forecast_test E:\Code\backups\Hospital_forecasting_db\backup_hospital_forecast_test_20260101_120000.dump
exit /b 2
