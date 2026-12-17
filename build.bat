@echo off
REM Local Windows build: creates dist\DomainX-Pro.exe
python -m pip install -r requirements.txt -r requirements-dev.txt || exit /b 1
python -m pytest -q || exit /b 1
pyinstaller --noconfirm --clean --windowed --onefile --name DomainX-Pro --icon assets/icons/app.ico --add-data "assets;assets" --collect-submodules dns --collect-data certifi --collect-submodules pyqtgraph main.py
echo Done: dist\DomainX-Pro.exe
