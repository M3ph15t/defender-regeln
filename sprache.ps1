# Defender-Regeln – Sprache der Oberfläche und der Konsolenausgaben
#
# Jede Datei des Programms holt sich ihre sichtbaren Texte über  T 'Deutscher Text {0}' $wert.
# In den XAML-Vorlagen steht dafür {{T:Deutscher Text}}; Uebersetze-Xaml ersetzt es.
# Deutsch steht im Quelltext, die englischen Entsprechungen stehen in der Tabelle unten.
# uebersetzung-pruefen.ps1 findet fehlende und überflüssige Einträge.
#
# Sprache: -Sprache auto|de|en beim Start, sonst die gespeicherte Wahl (daten\einstellungen.json),
# sonst die Anzeigesprache von Windows (Deutsch -> Deutsch, alles andere -> Englisch).

$script:SpracheDatei = Join-Path $PSScriptRoot 'daten\einstellungen.json'

function Hole-SpracheGespeichert {
    try {
        $wahl = [string](Get-Content -LiteralPath $script:SpracheDatei -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json).Sprache
        if ($wahl -in @('auto', 'de', 'en')) { return $wahl }
    } catch { }   # keine oder unlesbare Datei: automatisch
    'auto'
}

function Speichere-Sprache([string]$Wahl) {
    $ordner = Split-Path -Parent $script:SpracheDatei
    if (-not (Test-Path -LiteralPath $ordner)) { [void](New-Item -ItemType Directory -Path $ordner -Force) }
    [IO.File]::WriteAllText($script:SpracheDatei, (ConvertTo-Json @{ Sprache = $Wahl }), (New-Object Text.UTF8Encoding $true))
}

# 'auto' -> 'de' oder 'en'
function Loese-Sprache([string]$Wahl) {
    if ($Wahl -in @('de', 'en')) { return $Wahl }
    if ([Globalization.CultureInfo]::CurrentUICulture.TwoLetterISOLanguageName -eq 'de') { 'de' } else { 'en' }
}

# Legt die Sprache fest. Leere Vorgabe = gespeicherte Wahl.
function Setze-Sprache([string]$Vorgabe) {
    $script:SpracheWahl = if ($Vorgabe) { $Vorgabe } else { Hole-SpracheGespeichert }
    $script:SpracheAktiv = Loese-Sprache $script:SpracheWahl
    # Datum und Uhrzeit: im Englischen das Windows-Regionsformat, bei deutscher Region das amerikanische
    $script:Kultur = [Globalization.CultureInfo]::CurrentCulture
    if ($script:SpracheAktiv -eq 'en' -and $script:Kultur.TwoLetterISOLanguageName -eq 'de') {
        $script:Kultur = [Globalization.CultureInfo]::GetCultureInfo('en-US')
    }
}

function T([string]$Text) {
    if ($script:SpracheAktiv -eq 'en' -and $script:Englisch.ContainsKey($Text)) { $Text = $script:Englisch[$Text] }
    if ($args.Count) { $Text -f $args } else { $Text }
}

function Uebersetze-Xaml([string]$Xaml) {
    [regex]::Replace($Xaml, '\{\{T:(.+?)\}\}', { param($m) T $m.Groups[1].Value })
}

# Datum in der gewählten Sprache; $Deutsch ist das bisherige deutsche Format
function Zeige-Datum([datetime]$Zeit, [string]$Deutsch, [string]$Sonst) {
    if ($script:SpracheAktiv -eq 'de') { $Zeit.ToString($Deutsch) } else { $Zeit.ToString($Sonst, $script:Kultur) }
}

# Groß- und Kleinschreibung zählt, deshalb kein gewöhnliches @{}
$script:Englisch = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::Ordinal)
@{
    # --- Start, Meldungen
    'Defender-Regeln braucht Adminrechte, um die Einstellungen von Defender zu lesen und zu ändern. Die Abfrage wurde abgebrochen.' = 'Defender-Regeln needs administrator rights to read and change the Defender settings. The prompt was canceled.'
    'Defender-Regeln konnte nicht starten:' = 'Defender-Regeln could not start:'
    'Das hat nicht geklappt' = 'That did not work'
    'Fehler: {0}' = 'Error: {0}'
    'Abbrechen' = 'Cancel'
    'Bereit.' = 'Ready.'

    # --- ASR-Regeln: Namen nach Microsoft Learn (ASR rules reference)
    'Missbrauch verwundbarer signierter Treiber' = 'Block abuse of exploited vulnerable signed drivers (Device)'
    'Adobe Reader startet keine Kindprozesse' = 'Block Adobe Reader from creating child processes'
    'Office startet keine Kindprozesse' = 'Block all Office applications from creating child processes'
    'Diebstahl von Anmeldedaten aus LSASS' = 'Block credential stealing from the Windows local security authority subsystem'
    'Ausführbare Inhalte aus E-Mail/Webmail' = 'Block executable content from email client and webmail'
    'Unbekannte/seltene EXE' = 'Block executable files from running unless they meet a prevalence, age, or trusted list criterion'
    'Verschleierte Skripte' = 'Block execution of potentially obfuscated scripts'
    'JS/VBS startet heruntergeladene EXE' = 'Block JavaScript or VBScript from launching downloaded executable content'
    'Office erstellt ausführbare Inhalte' = 'Block Office applications from creating executable content'
    'Office injiziert Code in andere Prozesse' = 'Block Office applications from injecting code into other processes'
    'Outlook/Office-Kommunikation startet Kindprozesse' = 'Block Office communication application from creating child processes'
    'Persistenz über WMI' = 'Block persistence through WMI event subscription'
    'Prozesse aus PSExec/WMI-Befehlen' = 'Block process creations originating from PSExec and WMI commands'
    'Neustart im abgesicherten Modus' = 'Block rebooting machine in Safe Mode'
    'Unsignierte Programme von USB' = 'Block untrusted and unsigned processes that run from USB'
    'Kopierte/getarnte Systemprogramme' = 'Block use of copied or impersonated system tools'
    'Webshells (nur Server)' = 'Block Webshell creation for Servers'
    'Win32-API-Aufrufe aus Office-Makros' = 'Block Win32 API calls from Office macros'
    'Erweiterter Ransomware-Schutz' = 'Use advanced protection against ransomware'
    '(unbekannte Regel)' = '(unknown rule)'

    # --- Modi
    'Nicht konfiguriert' = 'Not configured'
    'Aus' = 'Off'
    'Audit' = 'Audit'
    'Warnen' = 'Warn'
    'Blockieren' = 'Block'

    # --- Reiter ASR-Regeln
    'ASR-Regeln' = 'ASR rules'
    'Ausnahmen' = 'Exclusions'
    'Logs' = 'Logs'
    'Ohne Adminrechte gestartet – Defender nimmt so keine Änderungen an.' = 'Started without administrator rights – Defender will not accept any changes.'
    'Blockieren = immer sperren · Warnen = sperren mit Meldung, 24 h freigebbar · Audit = nur protokollieren · Aus = ausdrücklich aus · Nicht konfiguriert = Regel löschen. Erst „Übernehmen“ schreibt die Änderungen.' = 'Block = always block · Warn = block with a notification, can be unblocked for 24 h · Audit = log only · Off = explicitly off · Not configured = remove the rule. Nothing is written until you click “Apply”.'
    'Neu laden (F5)' = 'Reload (F5)'
    'Verwerfen' = 'Discard'
    'Übernehmen' = 'Apply'
    'Übernehmen ({0})' = 'Apply ({0})'
    'bisher: {0}' = 'was: {0}'
    'Diese Änderung schreiben?' = 'Write this change?'
    'Diese {0} Änderungen schreiben?' = 'Write these {0} changes?'
    'Nicht alle Änderungen wurden übernommen.' = 'Not all changes were applied.'
    'Nicht alles hat geklappt' = 'Not everything worked'
    '1 Änderung geschrieben und gegengeprüft.' = '1 change written and verified.'
    '{0} Änderungen geschrieben und gegengeprüft.' = '{0} changes written and verified.'
    '{0}: gewünscht ''{1}'', tatsächlich ''{2}'' (der Modus ist für diese Regel evtl. nicht möglich)' = '{0}: requested ''{1}'', actual ''{2}'' (this rule may not support that mode)'
    'Regeln neu geladen.' = 'Rules reloaded.'
    'Änderungen verworfen.' = 'Changes discarded.'
    '{0} von {1} Regeln aktiv · {2}' = '{0} of {1} rules active · {2}'
    '1 Ausnahme' = '1 exclusion'
    '{0} Ausnahmen' = '{0} exclusions'
    'Ungespeicherte Änderungen' = 'Unsaved changes'
    'Schließen' = 'Close'
    'Zurück' = 'Back'
    '1 geänderte Regel wurde noch nicht übernommen. Trotzdem schließen?' = '1 changed rule has not been applied yet. Close anyway?'
    '{0} geänderte Regeln wurden noch nicht übernommen. Trotzdem schließen?' = '{0} changed rules have not been applied yet. Close anyway?'

    # --- Reiter Ausnahmen
    'ASR-Ausnahmen' = 'ASR exclusions'
    'Gelten nur für die ASR-Regeln – der Virenscan läuft weiter.' = 'Apply to the ASR rules only – virus scanning continues.'
    'Virenscan-Ausnahmen: Ordner und Dateien' = 'Virus scan exclusions: folders and files'
    'Werden gar nicht mehr gescannt.' = 'No longer scanned at all.'
    'Virenscan-Ausnahmen: Prozesse' = 'Virus scan exclusions: processes'
    'Alles, was dieses Programm öffnet, wird nicht gescannt.' = 'Anything this program opens is not scanned.'
    'Ordner' = 'Folder'
    'Datei' = 'File'
    'Programm' = 'Program'
    'Pfad' = 'Path'
    'Aus Sperren' = 'From blocked'
    'Entfernen' = 'Remove'
    'Ordner auswählen und eintragen' = 'Choose a folder and add it'
    'Datei auswählen und eintragen' = 'Choose a file and add it'
    'Pfad eintippen oder einfügen' = 'Type or paste a path'
    'Ein zuletzt gesperrtes Programm auswählen' = 'Choose a recently blocked program'
    'Markierten Eintrag entfernen (Entf)' = 'Remove the selected entry (Del)'
    'Keine Einträge' = 'No entries'
    'Schon eingetragen: {0}' = 'Already in the list: {0}'
    'Ausnahme eintragen?' = 'Add exclusion?'
    'Eintragen' = 'Add'
    'Ausnahme entfernen?' = 'Remove exclusion?'
    'Ausnahme eingetragen: {0}' = 'Exclusion added: {0}'
    'Ausnahme entfernt: {0}' = 'Exclusion removed: {0}'
    'Defender hat die Änderung nicht übernommen (evtl. Manipulationsschutz oder Richtlinie).' = 'Defender did not accept the change (possibly because of tamper protection or a policy).'
    'Pfad eintragen' = 'Add path'
    'Pfad eines Ordners oder einer Datei, z. B. C:\Tools\Beispiel.exe' = 'Path of a folder or file, e.g. C:\Tools\Example.exe'
    'Weiter' = 'Next'
    'Den Pfad gibt es nicht' = 'The path does not exist'
    'Trotzdem eintragen?' = 'Add it anyway?'
    'Trotzdem' = 'Add anyway'
    'Zuletzt gesperrte Programme' = 'Recently blocked programs'
    'Von den ASR-Regeln in den letzten 14 Tagen gesperrt oder gemeldet.' = 'Blocked or reported by the ASR rules in the last 14 days.'
    'Nur Programme freigeben, die du kennst und selbst gestartet hast.' = 'Only allow programs you know and started yourself.'
    'Als Ausnahme eintragen' = 'Add as exclusion'
    'Nichts gesperrt' = 'Nothing blocked'
    'In den letzten 14 Tagen hat Defender kein Programm per ASR gesperrt.' = 'Defender has not blocked any program through ASR in the last 14 days.'
    '1 Mal' = '1 time'
    '{0} Mal' = '{0} times'
    'Ordner für die Ausnahme auswählen' = 'Choose the folder to exclude'
    'Datei für die Ausnahme auswählen' = 'Choose the file to exclude'
    'Alle Dateien (*.*)|*.*' = 'All files (*.*)|*.*'
    'Programme (*.exe)|*.exe|Alle Dateien (*.*)|*.*' = 'Programs (*.exe)|*.exe|All files (*.*)|*.*'
    'Bitte erst einen Eintrag markieren.' = 'Please select an entry first.'
    'Ausnahmen neu geladen.' = 'Exclusions reloaded.'

    # --- Reiter Logs
    'Zeitraum' = 'Time range'
    'Aktualisieren' = 'Refresh'
    'NEU = seit dem letzten Aufruf dazugekommen' = 'NEW = added since the last time you looked'
    '1 Tag' = '1 day'
    '{0} Tage' = '{0} days'
    'Logs der letzten 24 Stunden geladen.' = 'Loaded the logs of the last 24 hours.'
    'Logs der letzten {0} Tage geladen.' = 'Loaded the logs of the last {0} days.'
    'Defender-Logs.ps1 fehlt neben diesem Skript: {0}' = 'Defender-Logs.ps1 is missing next to this script: {0}'

    # --- Sprachwahl
    'Automatisch' = 'Automatic'
    'Automatisch folgt der Anzeigesprache von Windows.' = 'Automatic follows the Windows display language.'
    'Sprache geändert' = 'Language changed'
    'Die neue Sprache gilt ab dem nächsten Start. Jetzt neu starten?' = 'The new language takes effect the next time the program starts. Restart now?'
    'Neu starten' = 'Restart'
    'Später' = 'Later'
    'Sprachwahl gespeichert.' = 'Language setting saved.'

    # --- Defender-Logs.ps1
    'Defender-Logs (letzte {0} Tage)' = 'Defender logs (last {0} days)'
    'Seltene EXE' = 'Rare EXE'
    'Ransomware erweitert' = 'Advanced ransomware protection'
    'LSASS-Diebstahl' = 'LSASS credential theft'
    'Office-Kindprozess' = 'Office child process'
    'JS/VBS startet EXE' = 'JS/VBS launches EXE'
    'USB unsigniert' = 'Unsigned from USB'
    'Verwundbare Treiber' = 'Vulnerable drivers'
    'WMI-Persistenz' = 'WMI persistence'
    'Neu' = 'New'
    'Zeit' = 'Time'
    'Bedrohung' = 'Threat'
    'Aktion' = 'Action'
    'Art' = 'Type'
    'Regel' = 'Rule'
    'Ziel' = 'Target'
    'Nutzer' = 'User'
    'Count' = 'Count'
    'Art, Regel, Programm' = 'Type, rule, program'
    'Zuletzt' = 'Last seen'
    'Status' = 'Status'
    'Dauer' = 'Duration'
    'Wert' = 'Value'
    'Neu seit dem letzten Aufruf ({0}) = gelb mit NEU' = 'New since the last run ({0}) = yellow, marked NEW'
    'Erster Aufruf: ab dem naechsten Mal werden neue Eintraege gelb markiert.' = 'First run: from the next run on, new entries are marked in yellow.'
    'Funde (1116 erkannt / 1117 Massnahme)' = 'Detections (1116 detected / 1117 action taken)'
    'Keine.' = 'None.'
    'ASR-Treffer (1121 blockiert/gewarnt, 1122 nur Audit)' = 'ASR events (1121 blocked/warned, 1122 audit only)'
    'Blockiert' = 'Blocked'
    '{0} harmlose LSASS-Zugriffe von {1} ausgeblendet.' = 'Hid {0} harmless LSASS accesses by {1}.'
    'Achtung - genauer ansehen (Programm ausserhalb von Windows/Programme oder bekanntes Werkzeug):' = 'Caution - take a closer look (program outside Windows/Program Files, or a known tool):'
    'Keine auffaelligen Programme unter den ASR-Treffern.' = 'No suspicious programs among the ASR events.'
    'Scans (1000 Start, 1001 fertig, 1002 abgebrochen)' = 'Scans (1000 started, 1001 finished, 1002 canceled)'
    'gestartet' = 'started'
    'fertig' = 'finished'
    'abgebrochen' = 'canceled'
    'Schnellscan' = 'Quick scan'
    'Vollscan' = 'Full scan'
    'Letzter Schnellscan: {0}   Letzter Vollscan: {1}' = 'Last quick scan: {0}   Last full scan: {1}'
    'Aenderungen an Defender-Einstellungen (5007)' = 'Changes to Defender settings (5007)'
    'Aenderungen, die du nicht selbst gemacht hast, sind ein Warnsignal.' = 'Changes you did not make yourself are a warning sign.'
    '{0} neue Eintraege seit dem letzten Aufruf.' = '{0} new entries since the last run.'
    'Nichts Neues seit dem letzten Aufruf.' = 'Nothing new since the last run.'
    'Anderen Zeitraum: Defender-Logs.ps1 -Tage 30' = 'Other time range: Defender-Logs.ps1 -Tage 30'

    # --- verknuepfung.ps1
    'Defender-Regeln.ps1 fehlt neben diesem Skript: {0}' = 'Defender-Regeln.ps1 is missing next to this script: {0}'
    'Entfernt: {0}' = 'Removed: {0}'
    'Dort liegt keine Verknuepfung: {0}' = 'There is no shortcut there: {0}'
    'Defender: ASR-Regeln, Ausnahmen und Logs' = 'Defender: ASR rules, exclusions and logs'
    'Angelegt: {0}' = 'Created: {0}'
    '  Startet: {0}' = '  Starts: {0}'
}.GetEnumerator() | ForEach-Object { $script:Englisch.Add($_.Key, $_.Value) }
$script:Englisch.Add('NEU', 'NEW')   # im @{} oben nicht möglich: gleicher Schlüssel wie 'Neu'
