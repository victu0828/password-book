@echo off
setlocal
title Password Book
cd /d "%~dp0"

if not exist "%~dp0password_book.py" goto noapp

rem ---- find Python ----
set "PY="
py -3 -c "import sys" >nul 2>nul
if not errorlevel 1 set "PY=py -3"
if defined PY goto havepy
python -c "import sys" >nul 2>nul
if not errorlevel 1 set "PY=python"
if defined PY goto havepy
goto nopy

:havepy
%PY% -c "import tkinter" >nul 2>nul
if errorlevel 1 goto notk

rem ---- first run: install the encryption package ----
%PY% -c "import cryptography" >nul 2>nul
if not errorlevel 1 goto run
echo.
echo First run: installing the "cryptography" package. Internet is needed this one time only.
echo.
%PY% -m pip install --user cryptography
if errorlevel 1 goto pipfail

:run
if "%PY%"=="py -3" goto runpyw
where pythonw >nul 2>nul
if errorlevel 1 goto runconsole
start "" pythonw "%~dp0password_book.py"
goto done

:runpyw
where pyw >nul 2>nul
if errorlevel 1 goto runconsole
start "" pyw -3 "%~dp0password_book.py"
goto done

:runconsole
%PY% "%~dp0password_book.py"
if errorlevel 1 pause
goto done

:noapp
echo.
echo [Error] password_book.py was not found.
echo Keep password_book.py in the same folder as this .bat file.
echo.
pause
exit /b 1

:nopy
echo.
echo [Error] Python was not found on this computer.
echo 1. Download Python 3 from https://www.python.org/downloads/
echo 2. During setup, tick "Add python.exe to PATH".
echo 3. Run this .bat file again.
echo.
pause
exit /b 1

:notk
echo.
echo [Error] This Python does not include tkinter, which the window needs.
echo Reinstall Python from https://www.python.org/downloads/ and keep "tcl/tk and IDLE" ticked.
echo.
pause
exit /b 1

:pipfail
echo.
echo [Error] Could not install "cryptography". Check the internet connection and run this file again.
echo.
pause
exit /b 1

:done
endlocal
