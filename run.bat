@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    py -3.12 -m venv .venv
    if errorlevel 1 goto failed
)
set "PY=.venv\Scripts\python.exe"
"%PY%" -m pip install --disable-pip-version-check --only-binary=:all: -r requirements.txt
if errorlevel 1 goto failed
"%PY%" -m streamlit run app.py --server.address 127.0.0.1 --server.headless false --browser.serverAddress 127.0.0.1
if not errorlevel 1 exit /b 0
:failed
echo Check the error above. Use Python 3.12 and install the packages in requirements.txt.
pause
exit /b 1
