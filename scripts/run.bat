@echo off
setlocal
cd /d "%~dp0.."

if "%HELIX_APP%"=="" set "HELIX_APP=HELIX_V11_12_honest.py"
if "%PYTHON%"=="" set "PYTHON=python"

"%PYTHON%" "%HELIX_APP%" %*
endlocal
