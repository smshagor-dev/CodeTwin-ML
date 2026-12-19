@echo off
setlocal
cd /d %~dp0..
git status --short --branch
if not "%ERRORLEVEL%"=="0" exit /b %ERRORLEVEL%
npm run release:build
if not "%ERRORLEVEL%"=="0" exit /b %ERRORLEVEL%
npm run release:collect
if not "%ERRORLEVEL%"=="0" exit /b %ERRORLEVEL%
git status --short --branch
echo v2.0.0 Windows release artifacts are under release\v2.0.0\windows\x64
for /f "delims=" %%I in ('dir /b /o-d "release\v2.0.0\windows\x64\*-setup.exe" 2^>nul') do (
  start "CodeTwin ML v2.0.0 Setup" "release\v2.0.0\windows\x64\%%I"
  goto :opened
)
echo Installer not found; setup was not launched.
:opened
