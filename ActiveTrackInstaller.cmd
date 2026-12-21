@echo off
rem Launch the ActiveTrackingLantern desktop installer window (no console window).
setlocal
cd /d "%~dp0"

set "PYW="
if defined KIT_DIR if exist "%KIT_DIR%\.venv\Scripts\pythonw.exe" (
  set "PYW=%KIT_DIR%\.venv\Scripts\pythonw.exe"
)
if not defined PYW (
  where pyw >nul 2>nul && set "PYW=pyw"
)
if not defined PYW (
  where pythonw >nul 2>nul && set "PYW=pythonw"
)
if not defined PYW (
  echo Python with tkinter was not found.
  echo Install Python 3.10+ from python.org with "tcl/tk and IDLE" enabled.
  pause
  exit /b 1
)

start "" "%PYW%" -B "%~dp0tools\installer_window.py"
