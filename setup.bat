@echo off
cd /d "%~dp0"
where py >nul 2>&1
if errorlevel 1 (
    echo Python launcher not found. Install Python 3.11 or later and enable Add Python to PATH.
    pause
    exit /b 1
)
if not exist .venv\Scripts\python.exe py -m venv .venv
if errorlevel 1 goto fail
.venv\Scripts\python -m pip install -r requirements.txt
if errorlevel 1 goto fail
echo.
echo Open http://127.0.0.1:8000 in your browser.
echo Press Ctrl+C to stop the server.
.venv\Scripts\python -m uvicorn main:app --host 127.0.0.1 --port 8000
exit /b
:fail
echo Setup did not finish. Review the error above.
pause
