# Legt die Verknuepfung "Defender-Regeln" an. Arbeitet relativ zum eigenen Ordner -
# nach dem Verschieben des Ordners einfach erneut aufrufen (ueber Verknuepfung-anlegen.cmd).
# Ohne Schalter: Startmenue.  -Desktop: zusaetzlich/stattdessen auf den Desktop.  -Entfernen: loeschen.
# -Ziel <Datei.lnk>: an einen frei gewaehlten Ort schreiben (fuer Tests).

[CmdletBinding()]
param([switch]$Desktop, [switch]$Entfernen, [string]$Ziel)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$skript = Join-Path $PSScriptRoot 'Defender-Regeln.ps1'
if (-not (Test-Path -LiteralPath $skript)) { throw "Defender-Regeln.ps1 fehlt neben diesem Skript: $PSScriptRoot" }

if ($Ziel)        { $lnk = $Ziel }
elseif ($Desktop) { $lnk = Join-Path ([Environment]::GetFolderPath('Desktop'))  'Defender-Regeln.lnk' }
else              { $lnk = Join-Path ([Environment]::GetFolderPath('Programs')) 'Defender-Regeln.lnk' }

if ($Entfernen) {
    if (Test-Path -LiteralPath $lnk) { Remove-Item -LiteralPath $lnk -Force; Write-Host "Entfernt: $lnk" }
    else { Write-Host "Dort liegt keine Verknuepfung: $lnk" }
    return
}

# Windows PowerShell 5.1 ist in jedem Windows enthalten - damit haengt nichts an einer Installation
$powershell = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'

$shell = New-Object -ComObject WScript.Shell
$s = $shell.CreateShortcut($lnk)
$s.TargetPath       = $powershell
$s.Arguments        = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$skript`""
$s.WorkingDirectory = $PSScriptRoot
$s.IconLocation     = (Join-Path $env:WINDIR 'System32\SecurityHealthSystray.exe') + ',0'
$s.Description      = 'Defender: ASR-Regeln, Ausnahmen und Logs'
$s.WindowStyle      = 7
$s.Save()

# "Als Administrator ausfuehren" in der .lnk setzen (Bit 0x20 im Header): Dann fragt der Explorer
# selbst einmal nach, und das Skript muss sich nicht erst ein zweites Mal erhoeht nachstarten.
$bytes = [IO.File]::ReadAllBytes($lnk)
if ($bytes.Length -gt 0x15) {
    $bytes[0x15] = $bytes[0x15] -bor 0x20
    [IO.File]::WriteAllBytes($lnk, $bytes)
}

Write-Host "Angelegt: $lnk"
Write-Host "  Startet: $skript"
