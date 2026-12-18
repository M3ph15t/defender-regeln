# Defender-Logs sichten: ASR-Treffer, Funde, Scans, Konfigurationsaenderungen
# Aufruf: powershell -File Defender-Logs.ps1 [-Tage 7] [-OhneMerken] [-OhneNeustart]
# -OhneNeustart: nicht selbst mit Adminrechten neu starten (so ruft die Oberflaeche das Skript auf)
# -OhneMerken: Zeitpunkt des Aufrufs nicht speichern (die NEU-Markierungen bleiben fuer den naechsten Aufruf)
param([int]$Tage = 7, [switch]$OhneMerken, [switch]$OhneNeustart)

# Adminrechte noetig (Defender-Log ist sonst nicht lesbar) -> selbst neu starten, mit derselben PowerShell
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin -and -not $OhneNeustart) {
    $arg = @('-NoExit', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Tage', $Tage)
    if ($OhneMerken) { $arg += '-OhneMerken' }
    Start-Process (Get-Process -Id $PID).Path -Verb RunAs -ArgumentList $arg
    exit
}

$Host.UI.RawUI.WindowTitle = "Defender-Logs (letzte $Tage Tage)"
$log   = 'Microsoft-Windows-Windows Defender/Operational'
$start = (Get-Date).AddDays(-$Tage)

$regeln = @{
    '01443614-cd74-433a-b99e-2ecdc07bfc25' = 'Seltene EXE'
    'c1db55ab-c21a-4637-bb3f-a12568109d35' = 'Ransomware erweitert'
    '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = 'LSASS-Diebstahl'
    'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = 'Office-Kindprozess'
    'd3e037e1-3eb8-44c8-a917-57927947596d' = 'JS/VBS startet EXE'
    '5beb7efe-fd9a-4556-801d-275e5ffc04cc' = 'Verschleierte Skripte'
    'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba7' = 'USB unsigniert'
    '56a863a9-875e-4185-98a7-b882c64b5ce5' = 'Verwundbare Treiber'
    'e6db77e5-3df2-4cf1-b95a-636979351e5b' = 'WMI-Persistenz'
}
$verdaechtig = 'AppData|\\Temp\\|Downloads|^[A-Z]:\\(?!Windows|Program)|comsvcs|procdump|mimikatz|rundll32|taskmgr'

function Get-Daten($ev) {
    $h = @{}
    foreach ($d in ([xml]$ev.ToXml()).Event.EventData.ChildNodes) { $h[$d.GetAttribute('Name')] = $d.InnerText }
    $h
}
function Ueberschrift($t) { Write-Host ""; Write-Host "=== $t ===" -ForegroundColor Cyan }

# Seit dem letzten Aufruf neue Eintraege gelb markieren
$datenOrdner = Join-Path $PSScriptRoot 'daten'
$stand = Join-Path $datenOrdner 'letzter-Lauf.txt'
$letzter = $null
if (Test-Path -LiteralPath $stand) {
    try { $letzter = [datetime]::Parse((Get-Content -LiteralPath $stand -Raw).Trim(), [Globalization.CultureInfo]::InvariantCulture) } catch { $letzter = $null }
}
$jetzt = Get-Date
$neuGesamt = 0

# Tabelle ausgeben; Zeilen mit Zeitfeld nach dem letzten Aufruf bekommen "NEU" und werden gelb
function Zeige($objs, [string]$zeitFeld = 'Zeit') {
    $liste = foreach ($o in $objs) {
        $neu = $letzter -and $o.$zeitFeld -gt $letzter
        if ($neu) { $script:neuGesamt++ }
        $o | Select-Object @{n='Neu'; e={ if ($neu) { 'NEU' } else { '' } }}, *
    }
    $liste | Format-Table -AutoSize -Wrap | Out-String -Stream -Width 250 | ForEach-Object {
        if ($_ -cmatch '^NEU\s') { Write-Host $_ -ForegroundColor Yellow } else { Write-Host $_ }
    }
}

if ($letzter) { Write-Host ("Neu seit dem letzten Aufruf ({0:dd.MM.yyyy HH:mm}) = gelb mit NEU" -f $letzter) -ForegroundColor Yellow }
else { Write-Host 'Erster Aufruf: ab dem naechsten Mal werden neue Eintraege gelb markiert.' -ForegroundColor DarkGray }

$alle = Get-WinEvent -FilterHashtable @{ LogName = $log; Id = 1000,1001,1002,1116,1117,1121,1122,5007; StartTime = $start } -ErrorAction SilentlyContinue

# 1) Gefundene Schadsoftware
Ueberschrift 'Funde (1116 erkannt / 1117 Massnahme)'
$funde = $alle | Where-Object Id -in 1116,1117 | ForEach-Object {
    $d = Get-Daten $_
    [pscustomobject]@{ Zeit = $_.TimeCreated; Id = $_.Id; Bedrohung = $d['Threat Name']; Aktion = $d['Action Name']; Datei = $d['Path'] }
}
if ($funde) { Zeige ($funde | Sort-Object Zeit -Descending) } else { Write-Host 'Keine.' -ForegroundColor Green }

# 2) ASR-Treffer
Ueberschrift 'ASR-Treffer (1121 blockiert/gewarnt, 1122 nur Audit)'
$asr = $alle | Where-Object Id -in 1121,1122 | ForEach-Object {
    $d = Get-Daten $_
    $id = "$($d['ID'])".ToLower()
    $name = $regeln[$id]; if (-not $name) { $name = $id }
    [pscustomobject]@{
        Zeit   = $_.TimeCreated
        Art    = if ($_.Id -eq 1121) { 'Blockiert' } else { 'Audit' }
        Regel  = $name
        Pfad   = $d['Path']
        Ziel   = $d['Process Name']
        Nutzer = $d['User']
    }
}
# Bekanntes Grundrauschen ausblenden: echtes svchost.exe aus System32 bei der LSASS-Regel
$rauschAsr = @($asr | Where-Object { $_.Regel -eq 'LSASS-Diebstahl' -and $_.Pfad -eq 'C:\Windows\System32\svchost.exe' })
$asr = @($asr | Where-Object { -not ($_.Regel -eq 'LSASS-Diebstahl' -and $_.Pfad -eq 'C:\Windows\System32\svchost.exe') })
if ($rauschAsr.Count) { Write-Host "$($rauschAsr.Count) harmlose LSASS-Zugriffe von C:\Windows\System32\svchost.exe ausgeblendet." -ForegroundColor DarkGray }
if ($asr) {
    Zeige ($asr | Group-Object Art, Regel, Pfad | Sort-Object Count -Descending |
        Select-Object Count, @{n='Art, Regel, Programm'; e={$_.Name}}, @{n='Zuletzt'; e={($_.Group.Zeit | Sort-Object)[-1]}}) 'Zuletzt'
    $auff = $asr | Where-Object { $_.Pfad -match $verdaechtig }
    if ($auff) {
        Write-Host 'Achtung - genauer ansehen (Programm ausserhalb von Windows/Programme oder bekanntes Werkzeug):' -ForegroundColor Red
        Zeige ($auff | Sort-Object Zeit -Descending | Select-Object Zeit, Art, Regel, Pfad, Ziel)
    } else {
        Write-Host 'Keine auffaelligen Programme unter den ASR-Treffern.' -ForegroundColor Green
    }
} else { Write-Host 'Keine.' -ForegroundColor Green }

# 3) Scans
Ueberschrift 'Scans (1000 Start, 1001 fertig, 1002 abgebrochen)'
# Benutzerdefinierte Kurzpruefungen (Index 3, z. B. von Programmen beim Download) ausblenden
$scans = $alle | Where-Object Id -in 1000,1001,1002 | ForEach-Object {
    $d = Get-Daten $_
    if ($d['Scan Parameters Index'] -eq '3') { return }
    [pscustomobject]@{
        Zeit   = $_.TimeCreated
        Status = switch ($_.Id) { 1000 {'gestartet'} 1001 {'fertig'} 1002 {'abgebrochen'} }
        Art    = $d['Scan Parameters']
        Dauer  = if ($_.Id -eq 1001) { '{0}:{1:D2}:{2:D2}' -f [int]$d['Scan Time Hours'], [int]$d['Scan Time Minutes'], [int]$d['Scan Time Seconds'] } else { '' }
    }
}
if ($scans) { Zeige ($scans | Sort-Object Zeit -Descending) } else { Write-Host 'Keine.' }
$st = Get-MpComputerStatus
Write-Host ("Letzter Schnellscan: {0}   Letzter Vollscan: {1}" -f $st.QuickScanEndTime, $st.FullScanEndTime)

# 4) Konfigurationsaenderungen
Ueberschrift 'Aenderungen an Defender-Einstellungen (5007)'
# Interne Statuswerte von Defender (Dienststart, Hinweisfenster, Pruefsummen) ausblenden
$rauschen = 'WdConfigHash|ToastOrSsoTrigger|InitializingComponentProgress|ServiceStartStates|ProductAppDataPath|IsServiceRunning'
$cfg = $alle | Where-Object Id -eq 5007 | ForEach-Object {
    $d = Get-Daten $_
    if ($d['New Value'] -match $rauschen) { return }
    [pscustomobject]@{ Zeit = $_.TimeCreated; Wert = ($d['New Value'] -replace '^HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\', '') }
}
if ($cfg) {
    Zeige ($cfg | Sort-Object Zeit -Descending)
    Write-Host 'Aenderungen, die du nicht selbst gemacht hast, sind ein Warnsignal.' -ForegroundColor DarkYellow
} else { Write-Host 'Keine.' -ForegroundColor Green }

Write-Host ""
if ($letzter) {
    if ($neuGesamt) { Write-Host "$neuGesamt neue Eintraege seit dem letzten Aufruf." -ForegroundColor Yellow }
    else { Write-Host 'Nichts Neues seit dem letzten Aufruf.' -ForegroundColor Green }
}
if (-not $OhneMerken) {
    if (-not (Test-Path -LiteralPath $datenOrdner)) { [void](New-Item -ItemType Directory -Path $datenOrdner) }
    Set-Content -LiteralPath $stand -Value $jetzt.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
}
Write-Host "Anderen Zeitraum: Defender-Logs.ps1 -Tage 30" -ForegroundColor DarkGray
