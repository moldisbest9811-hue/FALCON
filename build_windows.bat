@echo off
setlocal
cd /d "%~dp0"
echo.
echo  FALCON WINDOWS BUILD
echo  ====================
echo.

if not exist ".venv\Scripts\python.exe" (
  echo [ERROR] Create the Python 3.13 virtual environment first.
  echo py -3.13 -m venv .venv
  pause
  exit /b 1
)

call ".venv\Scripts\activate.bat"
python -m pip install --upgrade pip
python -m pip install -r requirements-build.txt
if errorlevel 1 goto :failed

python tools\make_icon.py
if errorlevel 1 goto :failed

python -m PyInstaller --noconfirm --clean --onefile --windowed ^
  --name FALCON --icon "assets\falcon.ico" ^
  --collect-submodules falcon_core --collect-submodules watchdog ^
  falcon_desktop.py
if errorlevel 1 goto :failed

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$exe=(Resolve-Path 'dist\FALCON.exe').Path; $desktop=[Environment]::GetFolderPath('Desktop'); $shortcut=Join-Path $desktop 'FALCON.lnk'; $shell=New-Object -ComObject WScript.Shell; $link=$shell.CreateShortcut($shortcut); $link.TargetPath=$exe; $link.WorkingDirectory=(Split-Path $exe); $link.Description='FALCON Security Console'; $link.IconLocation=$exe + ',0'; $link.Save()"
if errorlevel 1 goto :failed

echo.
echo [SUCCESS] FALCON.exe created in dist\
echo [SUCCESS] FALCON desktop shortcut created.
echo.
pause
exit /b 0

:failed
echo.
echo [ERROR] Build failed. Read the error above.
pause
exit /b 1
