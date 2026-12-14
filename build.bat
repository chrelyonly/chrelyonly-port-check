@echo off
setlocal EnableExtensions
cd /d "%~dp0"
if not exist dist mkdir dist
call :build windows amd64 || exit /b 1
call :build windows arm64 || exit /b 1
call :build linux amd64 || exit /b 1
call :build linux arm64 || exit /b 1
call :build darwin amd64 || exit /b 1
call :build darwin arm64 || exit /b 1
echo All six targets built successfully.
exit /b 0
:build
set "TARGET_OS=%~1"
set "TARGET_ARCH=%~2"
set "EXT="
if "%TARGET_OS%"=="windows" set "EXT=.exe"
echo Building dist\port-check-%TARGET_OS%-%TARGET_ARCH%%EXT%
set CGO_ENABLED=0
set GOOS=%TARGET_OS%
set GOARCH=%TARGET_ARCH%
go build -trimpath -ldflags="-s -w" -o "dist\port-check-%TARGET_OS%-%TARGET_ARCH%%EXT%" .
if errorlevel 1 exit /b 1
exit /b 0
