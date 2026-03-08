@echo off
cd /d "%~dp0"
go build -o app.exe
if %ERRORLEVEL% EQU 0 (
    echo Build successful!
    echo Run: app.exe
) else (
    echo Build failed!
)
