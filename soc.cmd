@echo off
if not exist "%~dp0.venv\Scripts\python.exe" (
  echo Not installed yet. Run install.ps1 first, see README.md.
  exit /b 1
)
"%~dp0.venv\Scripts\python.exe" "%~dp0soc.py" %*
