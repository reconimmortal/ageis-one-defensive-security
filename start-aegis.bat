@echo off
setlocal

set "ROOT_DIR=%~dp0"
if "%ROOT_DIR:~-1%"=="\" set "ROOT_DIR=%ROOT_DIR:~0,-1%"

if not exist "%ROOT_DIR%\.venv\Scripts\python.exe" (
    echo [ERROR] Python virtual environment not found at "%ROOT_DIR%\.venv\Scripts\python.exe".
    exit /b 1
)

if not exist "%ROOT_DIR%\frontend\package.json" (
    echo [ERROR] Frontend directory not found at "%ROOT_DIR%\frontend".
    exit /b 1
)

netstat -ano | findstr /R ":8000 .*LISTENING" >nul
if %ERRORLEVEL%==0 (
    echo [INFO] Port 8000 is already in use. Leaving existing backend process untouched.
) else (
    echo [INFO] Starting AEGIS ONE Backend on http://127.0.0.1:8000 ...
    start "AEGIS ONE Backend" cmd /k "cd /d "%ROOT_DIR%" && ".venv\Scripts\python.exe" -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000"
)

netstat -ano | findstr /R ":3000 .*LISTENING" >nul
if %ERRORLEVEL%==0 (
    echo [INFO] Port 3000 is already in use. Leaving existing frontend process untouched.
) else (
    echo [INFO] Starting AEGIS ONE Frontend on http://127.0.0.1:3000 ...
    start "AEGIS ONE Frontend" cmd /k "cd /d "%ROOT_DIR%\frontend" && npm run dev"
)

echo [DONE] Launcher finished.
echo   Backend : http://127.0.0.1:8000
echo   Frontend: http://127.0.0.1:3000
endlocal
