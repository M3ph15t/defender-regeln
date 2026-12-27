@echo off
rem Startet Defender-Regeln. Fragt einmal nach Adminrechten (Defender-Einstellungen lesen und aendern).
start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0Defender-Regeln.ps1" %*
