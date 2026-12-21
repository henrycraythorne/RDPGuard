@echo off
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Setup.ps1" -AskSharing
if errorlevel 1 echo Operation failed. Check errors above and run as administrator.
pause

