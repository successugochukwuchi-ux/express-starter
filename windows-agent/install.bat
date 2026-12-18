@echo off
setlocal
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 (
  echo Node.js is required. Install Node.js 20 or newer, then run this again.
  pause
  exit /b 1
)
if not exist .env copy .env.example .env >nul
call npm install
if errorlevel 1 (
  echo npm install failed.
  pause
  exit /b 1
)
echo.
echo Installed. Edit windows-agent\.env, then run start.bat.
pause
