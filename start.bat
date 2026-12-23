@echo off
title Routerly
cd /d "%~dp0"
where node >nul 2>nul || (echo Node.js is not installed. Get the LTS version from https://nodejs.org then run this file again. & pause & exit /b 1)
node bridge.js
pause
