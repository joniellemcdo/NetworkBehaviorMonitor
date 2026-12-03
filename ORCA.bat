
@echo off
setlocal
title ORCA Network Health Monitor
cd /d "%~dp0"

echo ==========================================
echo        ORCA Network Health Monitor
echo ==========================================
echo.

:: Check Python installation
echo [1/5] Checking Python...

python --version >nul 2>&1
if errorlevel 1 (
    echo Python is not installed or available in PATH.
    echo Please install Python 3.13.
    echo Select "Add Python to PATH" during installation.
    start "" "https://www.python.org/downloads/"
    goto failed
)

echo Python found.
echo.

:: Check Wireshark installation
echo [2/5] Checking Wireshark...

if not exist "C:\Program Files\Wireshark\tshark.exe" (
    echo TShark was not found.
    echo Please install Wireshark with TShark and Npcap.
    start "" "https://www.wireshark.org/download.html"
    goto failed
)

echo TShark found.
echo.

:: Check network capture availability
echo [3/5] Checking network capture...

"C:\Program Files\Wireshark\tshark.exe" -D >nul 2>&1

if errorlevel 1 (
    echo Network capture is unavailable.
    echo Please check your Wireshark and Npcap installation.
    goto failed
)

echo Network interface check passed.
echo.

:: Prepare the Python environment
echo [4/5] Preparing the application...

if not exist ".venv\Scripts\python.exe" (
    echo Creating virtual environment...
    python -m venv .venv
    if errorlevel 1 goto failed
)

echo Checking required packages...

".venv\Scripts\python.exe" -m pip install -r requirements.txt --disable-pip-version-check

if errorlevel 1 goto failed

echo Application setup complete.
echo.

:: Launch the application
echo [5/5] Launching ORCA Network Health Monitor...
echo.
echo Your browser should open automatically.
echo Keep this window open while using the application.
echo Press Ctrl+C to stop the application.
echo.

".venv\Scripts\python.exe" -m streamlit run app.py --server.address 127.0.0.1 --server.headless false

if errorlevel 1 goto failed

exit /b 0

:failed
echo.
echo ==========================================
echo Setup could not be completed.
echo Follow the instructions above and try again.
echo ==========================================
pause
exit /b 1
