@echo off
chcp 65001 >nul
setlocal
set "GUI_NAME=Masscan + Python 寻找你喜欢的 CloudFlare 反代IP"
py -3.7 -m pip install -r requirements.txt pyinstaller==4.10
py -3.7 -m PyInstaller --noconfirm --clean --onedir --windowed --icon logo.ico --manifest dpi.manifest --add-data "logo.png;." --add-data "CloudflareST.exe;." --add-data "masscan.exe;." --name "%GUI_NAME%" gui.py
endlocal
