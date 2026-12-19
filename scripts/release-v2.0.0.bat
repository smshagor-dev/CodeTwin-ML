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
