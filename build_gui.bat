@echo off
setlocal

if "%~1"=="" goto default_python
"%~1" "%~dp0scripts\build_windows.py"
exit /b %errorlevel%

:default_python
py -3.14 "%~dp0scripts\build_windows.py"
exit /b %errorlevel%
