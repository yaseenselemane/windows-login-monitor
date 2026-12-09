@echo off
rem Double-click to check your PC for suspicious logins. Click Yes on the admin prompt; the dashboard opens when done.
cd /d "%~dp0"
python login_monitor.py %*
pause
