@echo off
setlocal
cd /d "%~dp0"
if not exist node_modules (
  echo Run install.bat first.
  pause
  exit /b 1
)
if not exist .env (
  echo Missing .env. Copy .env.example to .env and edit it.
  pause
  exit /b 1
)
call npm start
pause
