@echo off
rem Legt die Verknuepfung "Defender-Regeln" im Startmenue an (nach dem Verschieben des Ordners erneut aufrufen).
rem Auf den Desktop: Verknuepfung-anlegen.cmd -Desktop      Entfernen: -Entfernen
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0verknuepfung.ps1" %*
pause
