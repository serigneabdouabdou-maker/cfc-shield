@echo off
chcp 65001 >nul
title Installateur CFC-Shield
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Installer-CFC-Shield.ps1"
