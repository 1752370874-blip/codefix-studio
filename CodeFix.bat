@echo off
rem ---------------------------------------------------------------
rem  CodeFix Studio launcher
rem
rem  Double-click      -> open the app on this folder
rem  Drag a folder on  -> open the app on that folder
rem
rem  Prefers dist\CodeFix.exe (packaged, no Python needed).
rem  Falls back to `python app.py` when the exe has not been built.
rem ---------------------------------------------------------------
setlocal
cd /d "%~dp0"

set "TARGET=%~1"
if "%TARGET%"=="" set "TARGET=%CD%"

if exist "dist\CodeFix.exe" (
  start "" "dist\CodeFix.exe" --path "%TARGET%"
  exit /b 0
)

where python >nul 2>nul
if errorlevel 1 (
  echo.
  echo   Neither dist\CodeFix.exe nor Python was found.
  echo.
  echo   Option A: build the exe once on this machine
  echo       python -m pip install pyinstaller
  echo       python build.py
  echo   Option B: install Python 3.9+ from https://www.python.org/downloads/
  echo       and tick "Add python.exe to PATH" during setup.
  echo.
  pause
  exit /b 1
)

echo   CodeFix Studio (source mode)
echo   Target: %TARGET%
echo.

python app.py --path "%TARGET%"
if errorlevel 1 (
  echo.
  echo   The app exited with an error. See the message above.
  pause
)
endlocal
