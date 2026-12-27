# Defender-Regeln – ASR-Regeln, Ausnahmen und Logs von Microsoft Defender ansehen und ändern (WPF)
# Portabel: Der Ordner lässt sich beliebig verschieben; gemerkt wird nur etwas im Unterordner daten\
# (letzter-Lauf.txt für die Logs, einstellungen.json für die Sprachwahl).
# Läuft mit Windows PowerShell 5.1 (in Windows enthalten) und mit PowerShell 7.
# Start über die Verknüpfung oder "Defender-Regeln starten.cmd".
#
# -Design auto|hell|dunkel   auto folgt der Windows-Einstellung für Apps
# -Sprache auto|de|en        auto folgt der Anzeigesprache von Windows; ohne Angabe gilt die gespeicherte Wahl
# -OhneAnzeige               baut alles auf, zeigt aber kein Fenster und fordert keine Adminrechte an (für Prüfungen)

[CmdletBinding()]
param(
    [ValidateSet('auto', 'hell', 'dunkel')][string]$Design = 'auto',
    [ValidateSet('auto', 'de', 'en')][string]$Sprache,
    [switch]$OhneAnzeige
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'sprache.ps1')
Setze-Sprache $Sprache

function Test-Erhoeht {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Ohne Adminrechte: einmal erhöht neu starten – mit derselben PowerShell, die gerade läuft
if (-not $OhneAnzeige -and -not (Test-Erhoeht)) {
    try {
        $argListe = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', "`"$PSCommandPath`"", '-Design', $Design)
        if ($Sprache) { $argListe += @('-Sprache', $Sprache) }
        Start-Process -FilePath (Get-Process -Id $PID).Path -Verb RunAs -WindowStyle Hidden -ArgumentList $argListe
    } catch {
        Add-Type -AssemblyName System.Windows.Forms
        [void][Windows.Forms.MessageBox]::Show((T 'Defender-Regeln braucht Adminrechte, um die Einstellungen von Defender zu lesen und zu ändern. Die Abfrage wurde abgebrochen.'), 'Defender-Regeln', 'OK', 'Warning')
    }
    exit
}

# Fehler beim Aufbau als Meldung zeigen (das Konsolenfenster ist ausgeblendet)
trap {
    if (-not $OhneAnzeige) {
        Add-Type -AssemblyName System.Windows.Forms
        [void][Windows.Forms.MessageBox]::Show("$(T 'Defender-Regeln konnte nicht starten:')`n`n$($_.Exception.Message)`n`n$($_.ScriptStackTrace)", 'Defender-Regeln', 'OK', 'Error')
    }
    break
}

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

if (-not ('DefenderRegeln.Sperre' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace DefenderRegeln {
    public static class Native {
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern uint PrivateExtractIcons(string file, int index, int cx, int cy, IntPtr[] icons, uint[] ids, uint count, uint flags);
        [DllImport("user32.dll")]
        public static extern bool DestroyIcon(IntPtr handle);
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        public static extern int SetCurrentProcessExplicitAppUserModelID(string id);
        [DllImport("dwmapi.dll")]
        public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);
    }
    // Ein zuletzt gesperrtes Programm (eigene Klasse, damit die Datenbindung von WPF sicher greift)
    public class Sperre {
        public string Pfad { get; set; }
        public string Regel { get; set; }
        public string Anzahl { get; set; }
        public string Zuletzt { get; set; }
    }
}
'@
}

# Eigene Anwendungskennung: Ohne sie ordnet Windows das Fenster in der Taskleiste powershell.exe zu
try { [void][DefenderRegeln.Native]::SetCurrentProcessExplicitAppUserModelID('DefenderRegeln.App') } catch { }

# ---------------------------------------------------------------- Defender: lesen und schreiben

# Alle bekannten ASR-Regeln (unbekannte GUIDs aus Defender werden trotzdem angezeigt)
$REGEL_NAMEN = [ordered]@{
    '56a863a9-875e-4185-98a7-b882c64b5ce5' = (T 'Missbrauch verwundbarer signierter Treiber')
    '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c' = (T 'Adobe Reader startet keine Kindprozesse')
    'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = (T 'Office startet keine Kindprozesse')
    '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = (T 'Diebstahl von Anmeldedaten aus LSASS')
    'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' = (T 'Ausführbare Inhalte aus E-Mail/Webmail')
    '01443614-cd74-433a-b99e-2ecdc07bfc25' = (T 'Unbekannte/seltene EXE')
    '5beb7efe-fd9a-4556-801d-275e5ffc04cc' = (T 'Verschleierte Skripte')
    'd3e037e1-3eb8-44c8-a917-57927947596d' = (T 'JS/VBS startet heruntergeladene EXE')
    '3b576869-a4ec-4529-8536-b80a7769e899' = (T 'Office erstellt ausführbare Inhalte')
    '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84' = (T 'Office injiziert Code in andere Prozesse')
    '26190899-1602-49e8-8b27-eb1d0a1ce869' = (T 'Outlook/Office-Kommunikation startet Kindprozesse')
    'e6db77e5-3df2-4cf1-b95a-636979351e5b' = (T 'Persistenz über WMI')
    'd1e49aac-8f56-4280-b9ba-993a6d77406c' = (T 'Prozesse aus PSExec/WMI-Befehlen')
    '33ddedf1-c6e0-47cb-833e-de6133960387' = (T 'Neustart im abgesicherten Modus')
    'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4' = (T 'Unsignierte Programme von USB')
    'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb' = (T 'Kopierte/getarnte Systemprogramme')
    'a8f5898e-1dc8-49a9-9878-85004b8a61e6' = (T 'Webshells (nur Server)')
    '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b' = (T 'Win32-API-Aufrufe aus Office-Makros')
    'c1db55ab-c21a-4637-bb3f-a12568109d35' = (T 'Erweiterter Ransomware-Schutz')
}
# Die Modi heißen im Programm immer gleich; angezeigt wird $MODUS_TEXT
$KEIN_MODUS    = 'Nicht konfiguriert'
$MODI          = @($KEIN_MODUS, 'Aus', 'Audit', 'Warnen', 'Blockieren')
$MODUS_TEXT    = @{ $KEIN_MODUS = (T 'Nicht konfiguriert'); 'Aus' = (T 'Aus'); 'Audit' = (T 'Audit'); 'Warnen' = (T 'Warnen'); 'Blockieren' = (T 'Blockieren') }
$MODUS_ZU_WERT = @{ 'Aus' = 'Disabled'; 'Blockieren' = 'Enabled'; 'Audit' = 'AuditMode'; 'Warnen' = 'Warn' }
$ZAHL_ZU_MODUS = @{ 0 = 'Aus'; 1 = 'Blockieren'; 2 = 'Audit'; 6 = 'Warnen' }

# Die drei Arten von Ausnahmen: Eigenschaft in Get-MpPreference = Parametername in Add-/Remove-MpPreference
$ARTEN = @(
    @{ Eig = 'AttackSurfaceReductionOnlyExclusions'; Titel = (T 'ASR-Ausnahmen')
       Text = (T 'Gelten nur für die ASR-Regeln – der Virenscan läuft weiter.')
       Ordner = $true; DateiText = (T 'Datei'); Sperren = $true; Heikel = $false }
    @{ Eig = 'ExclusionPath'; Titel = (T 'Virenscan-Ausnahmen: Ordner und Dateien')
       Text = (T 'Werden gar nicht mehr gescannt.')
       Ordner = $true; DateiText = (T 'Datei'); Sperren = $false; Heikel = $true }
    @{ Eig = 'ExclusionProcess'; Titel = (T 'Virenscan-Ausnahmen: Prozesse')
       Text = (T 'Alles, was dieses Programm öffnet, wird nicht gescannt.')
       Ordner = $false; DateiText = (T 'Programm'); Sperren = $false; Heikel = $true }
)

# GUID (klein) -> Modus als Zahl, so wie Defender ihn gerade führt
function Hole-AsrStand {
    $p = Get-MpPreference
    $h = @{}
    $ids = $p.AttackSurfaceReductionRules_Ids
    $akt = $p.AttackSurfaceReductionRules_Actions
    if ($null -ne $ids) {
        $ids = @($ids); $akt = @($akt)
        for ($i = 0; $i -lt $ids.Count; $i++) {
            if ($ids[$i]) { $h[([string]$ids[$i]).ToLower()] = [int]$akt[$i] }
        }
    }
    $h
}

function Modus-Aus-Zahl($Zahl) {
    if ($ZAHL_ZU_MODUS.ContainsKey([int]$Zahl)) { $ZAHL_ZU_MODUS[[int]$Zahl] } else { $KEIN_MODUS }
}

# Schreibt die Änderungen (Objekte mit Guid, Name, Alt, Neu) und prüft sie gegen. Liefert die Fehlertexte.
function Schreibe-AsrAenderungen($Aenderungen) {
    $fehler = @()
    foreach ($a in $Aenderungen) {
        try {
            if ($a.Neu -eq $KEIN_MODUS) {
                Remove-MpPreference -AttackSurfaceReductionRules_Ids $a.Guid -ErrorAction Stop
            } else {
                Add-MpPreference -AttackSurfaceReductionRules_Ids $a.Guid -AttackSurfaceReductionRules_Actions $MODUS_ZU_WERT[$a.Neu] -ErrorAction Stop
            }
        } catch { $fehler += "$($a.Name): $($_.Exception.Message)" }
    }
    # Gegenprüfen: Hat Defender den Wert wirklich angenommen?
    $stand = Hole-AsrStand
    foreach ($a in $Aenderungen) {
        $ist = if ($stand.ContainsKey($a.Guid)) { Modus-Aus-Zahl $stand[$a.Guid] } else { $KEIN_MODUS }
        if ($ist -ne $a.Neu) { $fehler += (T '{0}: gewünscht ''{1}'', tatsächlich ''{2}'' (der Modus ist für diese Regel evtl. nicht möglich)' $a.Name $MODUS_TEXT[$a.Neu] $MODUS_TEXT[$ist]) }
    }
    $fehler
}

function Hole-Ausnahmen([string]$Eig) {
    $p = Get-MpPreference
    $werte = @()
    foreach ($w in @($p.$Eig)) { if ($w -and "$w" -notmatch '^N/A') { $werte += [string]$w } }
    $werte
}

# Trägt eine Ausnahme ein oder entfernt sie und prüft gegen. Liefert '' oder den Fehlertext.
function Setze-Ausnahme([string]$Eig, [string]$Wert, [bool]$Hinzu) {
    $param = @{ $Eig = $Wert; ErrorAction = 'Stop' }
    try {
        if ($Hinzu) { Add-MpPreference @param } else { Remove-MpPreference @param }
    } catch { return (T 'Fehler: {0}' $_.Exception.Message) }
    $da = @(Hole-Ausnahmen $Eig) -contains $Wert
    if ($da -ne $Hinzu) { return (T 'Defender hat die Änderung nicht übernommen (evtl. Manipulationsschutz oder Richtlinie).') }
    ''
}

# Programme, die Defender zuletzt per ASR gesperrt hat (svchost aus System32 ausgeblendet)
function Hole-Gesperrte([int]$Tage = 14) {
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1121, 1122; StartTime = (Get-Date).AddDays(-$Tage) } -ErrorAction SilentlyContinue)
    $treffer = foreach ($e in $ev) {
        $h = @{}
        foreach ($x in ([xml]$e.ToXml()).Event.EventData.ChildNodes) { $h[$x.GetAttribute('Name')] = $x.InnerText }
        $pfad = [string]$h['Path']
        if ($pfad -and $pfad -ne 'C:\Windows\System32\svchost.exe') {
            $id = ([string]$h['ID']).ToLower()
            $n = if ($REGEL_NAMEN.Contains($id)) { $REGEL_NAMEN[$id] } else { $id }
            [pscustomobject]@{ Pfad = $pfad; Regel = $n; Zeit = $e.TimeCreated }
        }
    }
    $gruppen = @($treffer) | Where-Object { $_ } | Group-Object Pfad | ForEach-Object {
        [pscustomobject]@{
            Pfad    = $_.Name
            Anzahl  = $_.Count
            Regel   = (@($_.Group | ForEach-Object { $_.Regel } | Select-Object -Unique) -join ', ')
            Zuletzt = @($_.Group | ForEach-Object { $_.Zeit } | Sort-Object)[-1]
        }
    } | Sort-Object Zuletzt -Descending
    $gruppen
}

# ---------------------------------------------------------------- Design

function Test-DunklesDesign {
    try {
        $w = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' -Name AppsUseLightTheme -ErrorAction Stop
        return ($w.AppsUseLightTheme -eq 0)
    } catch { return $false }
}

$script:Dunkel = if ($Design -eq 'auto') { Test-DunklesDesign } else { $Design -eq 'dunkel' }

if ($script:Dunkel) {
    $FARBEN = @{
        Bg = '#18181B'; Flaeche = '#232328'; FlaecheHover = '#2C2C33'; Rand = '#36363E'
        Text = '#F4F4F5'; Gedaempft = '#A1A1AA'
        Akzent = '#4C8DF6'; AkzentHover = '#6AA1F8'; AkzentText = '#FFFFFF'; Auswahl = '#1F2C44'
        OkBg = '#173524'; OkFg = '#6FD896'; WarnBg = '#3A2E10'; WarnFg = '#F5C451'
        FehlerBg = '#42201F'; FehlerFg = '#F59B94'; Rollbalken = '#4A4A54'
    }
} else {
    $FARBEN = @{
        Bg = '#F4F5F7'; Flaeche = '#FFFFFF'; FlaecheHover = '#F0F2F6'; Rand = '#DDE0E6'
        Text = '#18181B'; Gedaempft = '#6B7280'
        Akzent = '#2563EB'; AkzentHover = '#1D4FD8'; AkzentText = '#FFFFFF'; Auswahl = '#E8EFFD'
        OkBg = '#E2F5E8'; OkFg = '#1B7A3D'; WarnBg = '#FFF3CC'; WarnFg = '#7A5500'
        FehlerBg = '#FDE8E7'; FehlerFg = '#B42318'; Rollbalken = '#C3C7CF'
    }
}

# Gemeinsame Pinsel und Stile; wird in jedes Fenster eingesetzt ({{Ressourcen}})
$script:RessourcenXaml = @'
<SolidColorBrush x:Key="Bg" Color="{{Bg}}"/>
<SolidColorBrush x:Key="Flaeche" Color="{{Flaeche}}"/>
<SolidColorBrush x:Key="FlaecheHover" Color="{{FlaecheHover}}"/>
<SolidColorBrush x:Key="Rand" Color="{{Rand}}"/>
<SolidColorBrush x:Key="Text" Color="{{Text}}"/>
<SolidColorBrush x:Key="Gedaempft" Color="{{Gedaempft}}"/>
<SolidColorBrush x:Key="Akzent" Color="{{Akzent}}"/>
<SolidColorBrush x:Key="AkzentHover" Color="{{AkzentHover}}"/>
<SolidColorBrush x:Key="AkzentText" Color="{{AkzentText}}"/>
<SolidColorBrush x:Key="Auswahl" Color="{{Auswahl}}"/>
<SolidColorBrush x:Key="OkBg" Color="{{OkBg}}"/>
<SolidColorBrush x:Key="OkFg" Color="{{OkFg}}"/>
<SolidColorBrush x:Key="WarnBg" Color="{{WarnBg}}"/>
<SolidColorBrush x:Key="WarnFg" Color="{{WarnFg}}"/>
<SolidColorBrush x:Key="FehlerBg" Color="{{FehlerBg}}"/>
<SolidColorBrush x:Key="FehlerFg" Color="{{FehlerFg}}"/>
<SolidColorBrush x:Key="Rollbalken" Color="{{Rollbalken}}"/>
<FontFamily x:Key="Symbole">Segoe Fluent Icons, Segoe MDL2 Assets</FontFamily>

<Style x:Key="Knopf" TargetType="Button">
    <Setter Property="Foreground" Value="{StaticResource Text}"/>
    <Setter Property="Background" Value="{StaticResource Flaeche}"/>
    <Setter Property="BorderBrush" Value="{StaticResource Rand}"/>
    <Setter Property="BorderThickness" Value="1"/>
    <Setter Property="Padding" Value="14,0"/>
    <Setter Property="Height" Value="36"/>
    <Setter Property="Cursor" Value="Hand"/>
    <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
    <Setter Property="Template">
        <Setter.Value>
            <ControlTemplate TargetType="Button">
                <Border x:Name="R" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                        BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="8">
                    <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center" Margin="{TemplateBinding Padding}"/>
                </Border>
                <ControlTemplate.Triggers>
                    <Trigger Property="IsMouseOver" Value="True">
                        <Setter TargetName="R" Property="Background" Value="{StaticResource FlaecheHover}"/>
                    </Trigger>
                    <Trigger Property="IsKeyboardFocused" Value="True">
                        <Setter TargetName="R" Property="BorderBrush" Value="{StaticResource Akzent}"/>
                    </Trigger>
                    <Trigger Property="IsPressed" Value="True">
                        <Setter TargetName="R" Property="Opacity" Value="0.75"/>
                    </Trigger>
                    <Trigger Property="IsEnabled" Value="False">
                        <Setter Property="Opacity" Value="0.4"/>
                    </Trigger>
                </ControlTemplate.Triggers>
            </ControlTemplate>
        </Setter.Value>
    </Setter>
</Style>

<Style x:Key="KnopfHaupt" TargetType="Button">
    <Setter Property="Foreground" Value="{StaticResource AkzentText}"/>
    <Setter Property="Background" Value="{StaticResource Akzent}"/>
    <Setter Property="Padding" Value="18,0"/>
    <Setter Property="Height" Value="38"/>
    <Setter Property="FontWeight" Value="SemiBold"/>
    <Setter Property="Cursor" Value="Hand"/>
    <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
    <Setter Property="Template">
        <Setter.Value>
            <ControlTemplate TargetType="Button">
                <Border x:Name="R" Background="{TemplateBinding Background}" CornerRadius="8"
                        BorderThickness="2" BorderBrush="Transparent">
                    <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center" Margin="{TemplateBinding Padding}"/>
                </Border>
                <ControlTemplate.Triggers>
                    <Trigger Property="IsMouseOver" Value="True">
                        <Setter TargetName="R" Property="Background" Value="{StaticResource AkzentHover}"/>
                    </Trigger>
                    <Trigger Property="IsKeyboardFocused" Value="True">
                        <Setter TargetName="R" Property="BorderBrush" Value="{StaticResource AkzentHover}"/>
                    </Trigger>
                    <Trigger Property="IsPressed" Value="True">
                        <Setter TargetName="R" Property="Opacity" Value="0.8"/>
                    </Trigger>
                    <Trigger Property="IsEnabled" Value="False">
                        <Setter Property="Opacity" Value="0.4"/>
                    </Trigger>
                </ControlTemplate.Triggers>
            </ControlTemplate>
        </Setter.Value>
    </Setter>
</Style>

<Style x:Key="Zeichen" TargetType="TextBlock">
    <Setter Property="FontFamily" Value="{StaticResource Symbole}"/>
    <Setter Property="FontSize" Value="14"/>
    <Setter Property="VerticalAlignment" Value="Center"/>
    <Setter Property="Margin" Value="0,1,8,0"/>
</Style>

<Style x:Key="Kasten" TargetType="Border">
    <Setter Property="Background" Value="{StaticResource Flaeche}"/>
    <Setter Property="BorderBrush" Value="{StaticResource Rand}"/>
    <Setter Property="BorderThickness" Value="1"/>
    <Setter Property="CornerRadius" Value="10"/>
    <Setter Property="Padding" Value="16,10"/>
</Style>

<!-- Rollbalken, senkrecht und waagerecht -->
<Style x:Key="Greifer" TargetType="Thumb">
    <Setter Property="Template">
        <Setter.Value>
            <ControlTemplate TargetType="Thumb">
                <Border Background="{StaticResource Rollbalken}" CornerRadius="3"/>
            </ControlTemplate>
        </Setter.Value>
    </Setter>
</Style>
<Style TargetType="ScrollBar">
    <Setter Property="Width" Value="10"/>
    <Setter Property="MinWidth" Value="10"/>
    <Setter Property="Background" Value="Transparent"/>
    <Setter Property="Template">
        <Setter.Value>
            <ControlTemplate TargetType="ScrollBar">
                <Grid Background="Transparent">
                    <Track x:Name="PART_Track" IsDirectionReversed="True">
                        <Track.Thumb>
                            <Thumb Style="{StaticResource Greifer}" Margin="2,0"/>
                        </Track.Thumb>
                    </Track>
                </Grid>
            </ControlTemplate>
        </Setter.Value>
    </Setter>
    <Style.Triggers>
        <Trigger Property="Orientation" Value="Horizontal">
            <Setter Property="Width" Value="Auto"/>
            <Setter Property="MinWidth" Value="0"/>
            <Setter Property="Height" Value="10"/>
            <Setter Property="MinHeight" Value="10"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="ScrollBar">
                        <Grid Background="Transparent">
                            <Track x:Name="PART_Track">
                                <Track.Thumb>
                                    <Thumb Style="{StaticResource Greifer}" Margin="0,2"/>
                                </Track.Thumb>
                            </Track>
                        </Grid>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Trigger>
    </Style.Triggers>
</Style>

<Style TargetType="ToolTip">
    <Setter Property="Background" Value="{StaticResource Flaeche}"/>
    <Setter Property="Foreground" Value="{StaticResource Text}"/>
    <Setter Property="BorderBrush" Value="{StaticResource Rand}"/>
    <Setter Property="Padding" Value="10,6"/>
</Style>

<!-- Karte in einer Liste (gesperrte Programme) -->
<Style x:Key="Karte" TargetType="ListBoxItem">
    <Setter Property="Margin" Value="0,0,4,8"/>
    <Setter Property="Padding" Value="14,10"/>
    <Setter Property="HorizontalContentAlignment" Value="Stretch"/>
    <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
    <Setter Property="Template">
        <Setter.Value>
            <ControlTemplate TargetType="ListBoxItem">
                <Border x:Name="R" Background="{StaticResource Flaeche}" BorderBrush="{StaticResource Rand}"
                        BorderThickness="1" CornerRadius="10" Padding="{TemplateBinding Padding}">
                    <ContentPresenter/>
                </Border>
                <ControlTemplate.Triggers>
                    <Trigger Property="IsMouseOver" Value="True">
                        <Setter TargetName="R" Property="Background" Value="{StaticResource FlaecheHover}"/>
                    </Trigger>
                    <Trigger Property="IsSelected" Value="True">
                        <Setter TargetName="R" Property="Background" Value="{StaticResource Auswahl}"/>
                        <Setter TargetName="R" Property="BorderBrush" Value="{StaticResource Akzent}"/>
                    </Trigger>
                </ControlTemplate.Triggers>
            </ControlTemplate>
        </Setter.Value>
    </Setter>
</Style>

<!-- Schlichte Zeile in einer Liste (Ausnahmen) -->
<Style x:Key="Eintrag" TargetType="ListBoxItem">
    <Setter Property="Foreground" Value="{StaticResource Text}"/>
    <Setter Property="Padding" Value="10,6"/>
    <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
    <Setter Property="Template">
        <Setter.Value>
            <ControlTemplate TargetType="ListBoxItem">
                <Border x:Name="R" Background="Transparent" CornerRadius="6" Padding="{TemplateBinding Padding}" Margin="0,1,4,1">
                    <ContentPresenter/>
                </Border>
                <ControlTemplate.Triggers>
                    <Trigger Property="IsMouseOver" Value="True">
                        <Setter TargetName="R" Property="Background" Value="{StaticResource FlaecheHover}"/>
                    </Trigger>
                    <Trigger Property="IsSelected" Value="True">
                        <Setter TargetName="R" Property="Background" Value="{StaticResource Auswahl}"/>
                    </Trigger>
                </ControlTemplate.Triggers>
            </ControlTemplate>
        </Setter.Value>
    </Setter>
</Style>

<!-- Reiter (RadioButton) -->
<Style x:Key="Reiter" TargetType="RadioButton">
    <Setter Property="Foreground" Value="{StaticResource Gedaempft}"/>
    <Setter Property="Cursor" Value="Hand"/>
    <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
    <Setter Property="Template">
        <Setter.Value>
            <ControlTemplate TargetType="RadioButton">
                <Border x:Name="R" Background="Transparent" CornerRadius="7" Padding="16,7,16,8">
                    <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                </Border>
                <ControlTemplate.Triggers>
                    <Trigger Property="IsMouseOver" Value="True">
                        <Setter TargetName="R" Property="Background" Value="{StaticResource FlaecheHover}"/>
                        <Setter Property="Foreground" Value="{StaticResource Text}"/>
                    </Trigger>
                    <Trigger Property="IsChecked" Value="True">
                        <Setter TargetName="R" Property="Background" Value="{StaticResource Akzent}"/>
                        <Setter Property="Foreground" Value="{StaticResource AkzentText}"/>
                        <Setter Property="FontWeight" Value="SemiBold"/>
                    </Trigger>
                </ControlTemplate.Triggers>
            </ControlTemplate>
        </Setter.Value>
    </Setter>
</Style>

<!-- Auswahlfeld (ComboBox) -->
<Style x:Key="AuswahlEintrag" TargetType="ComboBoxItem">
    <Setter Property="Foreground" Value="{StaticResource Text}"/>
    <Setter Property="Padding" Value="10,7"/>
    <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
    <Setter Property="Template">
        <Setter.Value>
            <ControlTemplate TargetType="ComboBoxItem">
                <Border x:Name="R" Background="Transparent" CornerRadius="6" Padding="{TemplateBinding Padding}" Margin="0,1">
                    <ContentPresenter/>
                </Border>
                <ControlTemplate.Triggers>
                    <Trigger Property="IsSelected" Value="True">
                        <Setter TargetName="R" Property="Background" Value="{StaticResource Auswahl}"/>
                    </Trigger>
                    <Trigger Property="IsHighlighted" Value="True">
                        <Setter TargetName="R" Property="Background" Value="{StaticResource FlaecheHover}"/>
                    </Trigger>
                </ControlTemplate.Triggers>
            </ControlTemplate>
        </Setter.Value>
    </Setter>
</Style>
<Style x:Key="Auswahlfeld" TargetType="ComboBox">
    <Setter Property="Foreground" Value="{StaticResource Text}"/>
    <Setter Property="Height" Value="36"/>
    <Setter Property="MaxDropDownHeight" Value="336"/>
    <Setter Property="ItemContainerStyle" Value="{StaticResource AuswahlEintrag}"/>
    <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
    <Setter Property="ScrollViewer.CanContentScroll" Value="False"/>
    <Setter Property="Template">
        <Setter.Value>
            <ControlTemplate TargetType="ComboBox">
                <Grid>
                    <ToggleButton x:Name="Knopf" Focusable="False" ClickMode="Press" Cursor="Hand"
                                  IsChecked="{Binding IsDropDownOpen, Mode=TwoWay, RelativeSource={RelativeSource TemplatedParent}}">
                        <ToggleButton.Template>
                            <ControlTemplate TargetType="ToggleButton">
                                <Border x:Name="R" Background="{StaticResource Bg}" BorderBrush="{StaticResource Rand}" BorderThickness="1" CornerRadius="8">
                                    <TextBlock Text="&#xE70D;" FontFamily="{StaticResource Symbole}" FontSize="11" Foreground="{StaticResource Gedaempft}"
                                               HorizontalAlignment="Right" VerticalAlignment="Center" Margin="0,1,12,0"/>
                                </Border>
                                <ControlTemplate.Triggers>
                                    <Trigger Property="IsMouseOver" Value="True">
                                        <Setter TargetName="R" Property="Background" Value="{StaticResource FlaecheHover}"/>
                                    </Trigger>
                                    <Trigger Property="IsChecked" Value="True">
                                        <Setter TargetName="R" Property="BorderBrush" Value="{StaticResource Akzent}"/>
                                    </Trigger>
                                </ControlTemplate.Triggers>
                            </ControlTemplate>
                        </ToggleButton.Template>
                    </ToggleButton>
                    <ContentPresenter IsHitTestVisible="False" Margin="12,0,34,0" VerticalAlignment="Center" HorizontalAlignment="Left"
                                      Content="{TemplateBinding SelectionBoxItem}" ContentTemplate="{TemplateBinding SelectionBoxItemTemplate}"/>
                    <Popup x:Name="PART_Popup" Placement="Bottom" VerticalOffset="4" AllowsTransparency="True" Focusable="False" PopupAnimation="Fade"
                           IsOpen="{Binding IsDropDownOpen, RelativeSource={RelativeSource TemplatedParent}}">
                        <Border Background="{StaticResource Flaeche}" BorderBrush="{StaticResource Rand}" BorderThickness="1" CornerRadius="10" Padding="5"
                                MinWidth="{TemplateBinding ActualWidth}" MaxHeight="{TemplateBinding MaxDropDownHeight}">
                            <ScrollViewer VerticalScrollBarVisibility="Auto">
                                <ItemsPresenter/>
                            </ScrollViewer>
                        </Border>
                    </Popup>
                </Grid>
                <ControlTemplate.Triggers>
                    <Trigger Property="IsEnabled" Value="False">
                        <Setter Property="Opacity" Value="0.4"/>
                    </Trigger>
                </ControlTemplate.Triggers>
            </ControlTemplate>
        </Setter.Value>
    </Setter>
</Style>

<!-- Eingabefeld -->
<Style x:Key="Eingabe" TargetType="TextBox">
    <Setter Property="Foreground" Value="{StaticResource Text}"/>
    <Setter Property="CaretBrush" Value="{StaticResource Text}"/>
    <Setter Property="SelectionBrush" Value="{StaticResource Akzent}"/>
    <Setter Property="Height" Value="36"/>
    <Setter Property="Padding" Value="10,0"/>
    <Setter Property="VerticalContentAlignment" Value="Center"/>
    <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
    <Setter Property="Template">
        <Setter.Value>
            <ControlTemplate TargetType="TextBox">
                <Border x:Name="R" Background="{StaticResource Flaeche}" BorderBrush="{StaticResource Rand}" BorderThickness="1" CornerRadius="8">
                    <ScrollViewer x:Name="PART_ContentHost" Margin="{TemplateBinding Padding}" VerticalAlignment="Center"/>
                </Border>
                <ControlTemplate.Triggers>
                    <Trigger Property="IsKeyboardFocused" Value="True">
                        <Setter TargetName="R" Property="BorderBrush" Value="{StaticResource Akzent}"/>
                    </Trigger>
                </ControlTemplate.Triggers>
            </ControlTemplate>
        </Setter.Value>
    </Setter>
</Style>
'@
foreach ($k in $FARBEN.Keys) { $script:RessourcenXaml = $script:RessourcenXaml.Replace("{{$k}}", $FARBEN[$k]) }

$NAMENSRAEUME = @'
xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
'@
$FENSTER_KOPF = $NAMENSRAEUME + @'

FontFamily="Segoe UI Variable Text, Segoe UI" FontSize="13.5" UseLayoutRounding="True"
'@

# ---------------------------------------------------------------- Fenster-Grundlagen

# Symbol aus einer EXE/DLL als WPF-Bild; 64 Pixel, damit es auch bei 150 % Skalierung scharf bleibt
function Hole-Bild([string]$Datei, [int]$Index = 0, [int]$Groesse = 64) {
    try {
        if (-not (Test-Path -LiteralPath $Datei -PathType Leaf)) { return $null }
        $griffe = New-Object IntPtr[] 1
        $ids = New-Object uint32[] 1
        $n = [DefenderRegeln.Native]::PrivateExtractIcons($Datei, $Index, $Groesse, $Groesse, $griffe, $ids, 1, 0)
        if ($n -lt 1 -or $n -eq [uint32]::MaxValue -or $griffe[0] -eq [IntPtr]::Zero) { return $null }
        try {
            $bild = [Windows.Interop.Imaging]::CreateBitmapSourceFromHIcon($griffe[0], [Windows.Int32Rect]::Empty,
                [Windows.Media.Imaging.BitmapSizeOptions]::FromEmptyOptions())
            $bild.Freeze()
            return $bild
        } finally { [void][DefenderRegeln.Native]::DestroyIcon($griffe[0]) }
    } catch { return $null }
}

$script:Symbol = Hole-Bild (Join-Path $env:WINDIR 'System32\SecurityHealthSystray.exe') 0   # Defender-Schild
if (-not $script:Symbol) { $script:Symbol = Hole-Bild (Join-Path $env:WINDIR 'System32\imageres.dll') 73 }

$script:Fenster = $null
$script:DialogHaken = $null   # nur für Prüfungen: ersetzt ShowDialog

function Neues-Fenster([string]$Xaml) {
    $x = (Uebersetze-Xaml $Xaml).Replace('{{Kopf}}', $FENSTER_KOPF).Replace('{{Ressourcen}}', $script:RessourcenXaml)
    $f = [Windows.Markup.XamlReader]::Parse($x)
    if ($script:Symbol) { $f.Icon = $script:Symbol }
    # dunkle Titelleiste passend zum Design (DWMWA_USE_IMMERSIVE_DARK_MODE = 20)
    $f.Add_SourceInitialized({
        try {
            $griff = (New-Object Windows.Interop.WindowInteropHelper $this).Handle
            $an = [int][bool]$script:Dunkel
            [void][DefenderRegeln.Native]::DwmSetWindowAttribute($griff, 20, [ref]$an, 4)
        } catch { }
    })
    $f
}

# Einzelnes Bauteil (Zeile, Knopf) aus XAML; Stile kommen per DynamicResource aus dem Fenster
function Neues-Bauteil([string]$Xaml) {
    [Windows.Markup.XamlReader]::Parse((Uebersetze-Xaml $Xaml).Replace('{{NS}}', $NAMENSRAEUME))
}

function Oeffne-Dialog($F) {
    if ($script:DialogHaken) { & $script:DialogHaken $F; return }
    if ($script:Fenster -and $script:Fenster.IsVisible) {
        $F.Owner = $script:Fenster
        $F.WindowStartupLocation = 'CenterOwner'
    } else {
        $F.WindowStartupLocation = 'CenterScreen'
    }
    [void]$F.ShowDialog()
}

# Schließt das Fenster des geklickten Knopfs und merkt sich die Antwort in Tag
$SCHLIESSE_JA   = { $f = [Windows.Window]::GetWindow($this); $f.Tag = $true;  $f.Close() }
$SCHLIESSE_NEIN = { $f = [Windows.Window]::GetWindow($this); $f.Tag = $false; $f.Close() }

# ---------------------------------------------------------------- Meldungen

$MELDUNG_XAML = @'
<Window {{Kopf}} Title="Defender-Regeln" Width="520" SizeToContent="Height" MaxHeight="760" ResizeMode="NoResize" ShowInTaskbar="False"
        Background="{DynamicResource Bg}" Foreground="{DynamicResource Text}">
    <Window.Resources>{{Ressourcen}}</Window.Resources>
    <Grid Background="{StaticResource Bg}">
        <Grid Margin="24,22,24,20">
            <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
            <Grid>
                <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                <TextBlock x:Name="Zeichen" FontFamily="{StaticResource Symbole}" FontSize="26" VerticalAlignment="Top" Margin="0,2,16,0"/>
                <Grid Grid.Column="1">
                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
                    <TextBlock x:Name="Kopfzeile" FontSize="16" FontWeight="SemiBold" TextWrapping="Wrap"/>
                    <ScrollViewer Grid.Row="1" VerticalScrollBarVisibility="Auto" Margin="0,8,0,0">
                        <TextBlock x:Name="Inhalt" TextWrapping="Wrap" LineHeight="20" Foreground="{StaticResource Gedaempft}"/>
                    </ScrollViewer>
                </Grid>
            </Grid>
            <StackPanel Grid.Row="1" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,24,0,0">
                <Button x:Name="BtnNein" Style="{StaticResource Knopf}" MinWidth="100" Height="38" IsCancel="True"/>
                <Button x:Name="BtnJa" Style="{StaticResource KnopfHaupt}" MinWidth="100" Margin="8,0,0,0" IsDefault="True"/>
            </StackPanel>
        </Grid>
    </Grid>
</Window>
'@

# Liefert $true bei Ja/OK. Ohne -Nein gibt es nur einen Knopf.
function Zeige-Meldung {
    param(
        [string]$Text,
        [string]$Kopf = 'Defender-Regeln',
        [ValidateSet('Info', 'Fehler', 'Frage', 'Warnung')][string]$Art = 'Info',
        [string]$Ja = 'OK',
        [string]$Nein = ''
    )
    $f = Neues-Fenster $MELDUNG_XAML
    $f.Tag = $false
    $z = $f.FindName('Zeichen')
    switch ($Art) {
        'Fehler'  { $z.Text = [string][char]0xEA39; $z.Foreground = $f.FindResource('FehlerFg') }
        'Warnung' { $z.Text = [string][char]0xE7BA; $z.Foreground = $f.FindResource('WarnFg') }
        'Frage'   { $z.Text = [string][char]0xE9CE; $z.Foreground = $f.FindResource('Akzent') }
        default   { $z.Text = [string][char]0xE946; $z.Foreground = $f.FindResource('Akzent') }
    }
    $f.FindName('Kopfzeile').Text = $Kopf
    $f.FindName('Inhalt').Text = $Text
    # eigene Namen: $ja/$nein wären dieselben Variablen wie die Parameter -Ja/-Nein (Groß/Klein ist egal)
    $knopfJa = $f.FindName('BtnJa'); $knopfNein = $f.FindName('BtnNein')
    $knopfJa.Content = $Ja
    $knopfJa.Add_Click($SCHLIESSE_JA)
    if ($Nein) { $knopfNein.Content = $Nein; $knopfNein.Add_Click($SCHLIESSE_NEIN) }
    else { $knopfNein.Visibility = 'Collapsed'; $knopfJa.IsCancel = $true }
    Oeffne-Dialog $f
    [bool]$f.Tag
}

# ---------------------------------------------------------------- Hauptfenster

$HAUPT_XAML = @'
<Window {{Kopf}} Title="Defender-Regeln" Width="1060" Height="800" MinWidth="900" MinHeight="600"
        WindowStartupLocation="CenterScreen" Background="{DynamicResource Bg}" Foreground="{DynamicResource Text}">
    <Window.Resources>{{Ressourcen}}</Window.Resources>

    <Grid Background="{StaticResource Bg}">
        <Grid Margin="26,22,26,14">
            <Grid.RowDefinitions>
                <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/>
            </Grid.RowDefinitions>

            <!-- Kopf -->
            <Grid>
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/>
                </Grid.ColumnDefinitions>
                <Image x:Name="KopfBild" Width="44" Height="44" Margin="0,0,16,0" VerticalAlignment="Center"
                       RenderOptions.BitmapScalingMode="HighQuality"/>
                <StackPanel Grid.Column="1" VerticalAlignment="Center">
                    <TextBlock Text="Defender-Regeln" FontFamily="Segoe UI Variable Display, Segoe UI" FontSize="23" FontWeight="SemiBold"/>
                    <TextBlock x:Name="Untertitel" Foreground="{StaticResource Gedaempft}" Margin="0,2,0,0"/>
                </StackPanel>
                <Border Grid.Column="2" Background="{StaticResource Flaeche}" BorderBrush="{StaticResource Rand}" BorderThickness="1"
                        CornerRadius="10" Padding="4" VerticalAlignment="Center">
                    <StackPanel Orientation="Horizontal">
                        <RadioButton x:Name="ReiterRegeln" Style="{StaticResource Reiter}" GroupName="Reiter" Content="{{T:ASR-Regeln}}" IsChecked="True"/>
                        <RadioButton x:Name="ReiterAusnahmen" Style="{StaticResource Reiter}" GroupName="Reiter" Content="{{T:Ausnahmen}}" Margin="2,0"/>
                        <RadioButton x:Name="ReiterLogs" Style="{StaticResource Reiter}" GroupName="Reiter" Content="{{T:Logs}}"/>
                    </StackPanel>
                </Border>
            </Grid>

            <!-- Hinweis ohne Adminrechte -->
            <Border x:Name="AdminHinweis" Grid.Row="1" Background="{StaticResource WarnBg}" CornerRadius="10"
                    Padding="14,10" Margin="0,18,0,0" Visibility="Collapsed">
                <StackPanel Orientation="Horizontal">
                    <TextBlock Style="{StaticResource Zeichen}" Text="&#xE7BA;" Foreground="{StaticResource WarnFg}" FontSize="16"/>
                    <TextBlock Foreground="{StaticResource WarnFg}" VerticalAlignment="Center"
                               Text="{{T:Ohne Adminrechte gestartet – Defender nimmt so keine Änderungen an.}}"/>
                </StackPanel>
            </Border>

            <!-- Reiter 1: ASR-Regeln -->
            <Grid x:Name="SeiteRegeln" Grid.Row="2" Margin="0,20,0,0">
                <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                <ScrollViewer VerticalScrollBarVisibility="Auto" Focusable="False">
                    <StackPanel x:Name="RegelStapel"/>
                </ScrollViewer>
                <Grid Grid.Row="1" Margin="0,8,0,0">
                    <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
                    <TextBlock TextWrapping="Wrap" Foreground="{StaticResource Gedaempft}" FontSize="12" VerticalAlignment="Center" Margin="2,0,18,0" LineHeight="17"
                               Text="{{T:Blockieren = immer sperren · Warnen = sperren mit Meldung, 24 h freigebbar · Audit = nur protokollieren · Aus = ausdrücklich aus · Nicht konfiguriert = Regel löschen. Erst „Übernehmen“ schreibt die Änderungen.}}"/>
                    <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
                        <Button x:Name="BtnNeuLaden" Style="{StaticResource Knopf}" Padding="11,0" Height="38" Margin="0,0,8,0" ToolTip="{{T:Neu laden (F5)}}">
                            <TextBlock Style="{StaticResource Zeichen}" Text="&#xE72C;" Margin="0"/>
                        </Button>
                        <Button x:Name="BtnVerwerfen" Style="{StaticResource Knopf}" Height="38" Margin="0,0,8,0" Content="{{T:Verwerfen}}"/>
                        <Button x:Name="BtnUebernehmen" Style="{StaticResource KnopfHaupt}">
                            <StackPanel Orientation="Horizontal">
                                <TextBlock Style="{StaticResource Zeichen}" Text="&#xE73E;" FontSize="13"/>
                                <TextBlock x:Name="UebernehmenText" Text="{{T:Übernehmen}}" FontWeight="SemiBold" VerticalAlignment="Center"/>
                            </StackPanel>
                        </Button>
                    </StackPanel>
                </Grid>
            </Grid>

            <!-- Reiter 2: Ausnahmen -->
            <Grid x:Name="SeiteAusnahmen" Grid.Row="2" Margin="0,20,0,0" Visibility="Collapsed">
                <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="*"/><RowDefinition Height="*"/></Grid.RowDefinitions>
            </Grid>

            <!-- Reiter 3: Logs -->
            <Grid x:Name="SeiteLogs" Grid.Row="2" Margin="0,20,0,0" Visibility="Collapsed">
                <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
                <StackPanel Orientation="Horizontal">
                    <TextBlock Text="{{T:Zeitraum}}" VerticalAlignment="Center" Margin="2,0,10,0"/>
                    <ComboBox x:Name="LogTage" Style="{StaticResource Auswahlfeld}" Width="130"/>
                    <Button x:Name="BtnLog" Style="{StaticResource Knopf}" Margin="8,0,0,0">
                        <StackPanel Orientation="Horizontal">
                            <TextBlock Style="{StaticResource Zeichen}" Text="&#xE72C;"/>
                            <TextBlock Text="{{T:Aktualisieren}}" VerticalAlignment="Center"/>
                        </StackPanel>
                    </Button>
                    <TextBlock Text="{{T:NEU = seit dem letzten Aufruf dazugekommen}}" Foreground="{StaticResource Gedaempft}" FontSize="12"
                               VerticalAlignment="Center" Margin="16,0,0,0"/>
                </StackPanel>
                <Border Grid.Row="1" Style="{StaticResource Kasten}" Padding="14,12,6,6" Margin="0,12,0,0">
                    <RichTextBox x:Name="LogText" IsReadOnly="True" BorderThickness="0" Background="Transparent" Foreground="{StaticResource Text}"
                                 FontFamily="Cascadia Mono, Consolas" FontSize="12.5" Padding="0"
                                 VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto"/>
                </Border>
            </Grid>

            <!-- Statuszeile und Sprachwahl -->
            <Grid Grid.Row="3" Margin="2,10,0,0">
                <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
                <TextBlock x:Name="Status" Foreground="{StaticResource Gedaempft}" FontSize="12" VerticalAlignment="Center"
                           Margin="0,0,16,0" TextTrimming="CharacterEllipsis"/>
                <TextBlock Grid.Column="1" Text="Sprache / Language" Foreground="{StaticResource Gedaempft}" FontSize="12"
                           VerticalAlignment="Center" Margin="0,0,8,0"/>
                <ComboBox x:Name="FeldSprache" Grid.Column="2" Style="{StaticResource Auswahlfeld}" Width="124" Height="28" FontSize="12"
                          AutomationProperties.Name="Sprache / Language" ToolTip="{{T:Automatisch folgt der Anzeigesprache von Windows.}}"/>
            </Grid>
        </Grid>
    </Grid>
</Window>
'@

$Fenster = Neues-Fenster $HAUPT_XAML
$script:Fenster = $Fenster

$Untertitel      = $Fenster.FindName('Untertitel')
$Status          = $Fenster.FindName('Status')
$AdminHinweis    = $Fenster.FindName('AdminHinweis')
$ReiterRegeln    = $Fenster.FindName('ReiterRegeln')
$ReiterAusnahmen = $Fenster.FindName('ReiterAusnahmen')
$ReiterLogs      = $Fenster.FindName('ReiterLogs')
$SeiteRegeln     = $Fenster.FindName('SeiteRegeln')
$SeiteAusnahmen  = $Fenster.FindName('SeiteAusnahmen')
$SeiteLogs       = $Fenster.FindName('SeiteLogs')
$RegelStapel     = $Fenster.FindName('RegelStapel')
$BtnNeuLaden     = $Fenster.FindName('BtnNeuLaden')
$BtnVerwerfen    = $Fenster.FindName('BtnVerwerfen')
$BtnUebernehmen  = $Fenster.FindName('BtnUebernehmen')
$UebernehmenText = $Fenster.FindName('UebernehmenText')
$LogTage         = $Fenster.FindName('LogTage')
$BtnLog          = $Fenster.FindName('BtnLog')
$LogText         = $Fenster.FindName('LogText')
$FeldSprache     = $Fenster.FindName('FeldSprache')
$Fenster.FindName('KopfBild').Source = $script:Symbol

function Melde([string]$Text) { $Status.Text = ('{0}  {1}' -f (Get-Date -Format 'HH:mm:ss'), $Text) }

function Zeige-Fehler([string]$Text) {
    Melde (T 'Fehler: {0}' $Text)
    [void](Zeige-Meldung -Text $Text -Kopf (T 'Das hat nicht geklappt') -Art Fehler)
}

# ---------------------------------------------------------------- Reiter 1: ASR-Regeln

$REGEL_XAML = @'
<Border {{NS}} Background="{DynamicResource Flaeche}" BorderBrush="{DynamicResource Rand}" BorderThickness="1"
        CornerRadius="10" Padding="14,8" Margin="0,0,4,8">
    <Grid>
        <Grid.ColumnDefinitions>
            <ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="Auto"/>
        </Grid.ColumnDefinitions>
        <Ellipse x:Name="Punkt" Width="10" Height="10" Margin="2,0,14,0" VerticalAlignment="Center"/>
        <StackPanel Grid.Column="1" VerticalAlignment="Center">
            <TextBlock x:Name="Name" FontSize="14.5" TextTrimming="CharacterEllipsis"/>
            <TextBlock x:Name="Guid" Foreground="{DynamicResource Gedaempft}" FontSize="12" Margin="0,2,0,0"/>
        </StackPanel>
        <Border x:Name="Geaendert" Grid.Column="2" Background="{DynamicResource WarnBg}" CornerRadius="11" Padding="12,3,12,4"
                Margin="12,0" VerticalAlignment="Center" Visibility="Collapsed">
            <TextBlock x:Name="GeaendertText" Foreground="{DynamicResource WarnFg}" FontSize="12" FontWeight="SemiBold"/>
        </Border>
        <ComboBox x:Name="Modus" Grid.Column="3" Width="190" Style="{DynamicResource Auswahlfeld}" VerticalAlignment="Center"/>
    </Grid>
</Border>
'@

$script:Zeilen = [ordered]@{}   # GUID -> @{ Guid; Name; Alt; Rahmen; Punkt; NameText; Geaendert; GeaendertText; Modus }
$script:Laedt = $false

function Farbe-Fuer-Modus([string]$Modus) {
    switch ($Modus) {
        'Blockieren' { 'OkFg' }
        'Warnen'     { 'WarnFg' }
        'Audit'      { 'Akzent' }
        'Aus'        { 'Gedaempft' }
        default      { 'Rand' }
    }
}

# Gewählter Modus einer Zeile (die Einträge des Auswahlfelds tragen ihn in Tag, angezeigt wird die Übersetzung)
function Hole-Modus($Z) { [string]$Z.Modus.SelectedItem.Tag }

function Zeichne-Zeile($Z) {
    $neu = Hole-Modus $Z
    $geaendert = ($neu -ne $Z.Alt)
    $Z.Punkt.Fill = $Fenster.FindResource((Farbe-Fuer-Modus $neu))
    $Z.NameText.FontWeight = if ($neu -ne $KEIN_MODUS) { 'SemiBold' } else { 'Normal' }
    $Z.NameText.Foreground = $Fenster.FindResource($(if ($neu -ne $KEIN_MODUS) { 'Text' } else { 'Gedaempft' }))
    $Z.Rahmen.BorderBrush = $Fenster.FindResource($(if ($geaendert) { 'WarnFg' } else { 'Rand' }))
    $Z.Geaendert.Visibility = if ($geaendert) { 'Visible' } else { 'Collapsed' }
    $Z.GeaendertText.Text = (T 'bisher: {0}' $MODUS_TEXT[$Z.Alt])
}

function Hole-Aenderungen {
    $aend = @()
    foreach ($z in $script:Zeilen.Values) {
        $neu = Hole-Modus $z
        if ($neu -ne $z.Alt) { $aend += [pscustomobject]@{ Guid = $z.Guid; Name = $z.Name; Alt = $z.Alt; Neu = $neu } }
    }
    $aend
}

function Zeichne-RegelLeiste {
    $n = @(Hole-Aenderungen).Count
    $BtnUebernehmen.IsEnabled = ($n -gt 0)
    $BtnVerwerfen.IsEnabled = ($n -gt 0)
    $UebernehmenText.Text = if ($n -gt 0) { T 'Übernehmen ({0})' $n } else { T 'Übernehmen' }
}

function Lade-Regeln {
    $stand = Hole-AsrStand
    $script:Laedt = $true
    try {
        $RegelStapel.Children.Clear()
        $script:Zeilen = [ordered]@{}
        $guids = @($REGEL_NAMEN.Keys) + @($stand.Keys | Where-Object { -not $REGEL_NAMEN.Contains($_) } | Sort-Object)
        foreach ($g in $guids) {
            $modus = if ($stand.ContainsKey($g)) { Modus-Aus-Zahl $stand[$g] } else { $KEIN_MODUS }
            $name = if ($REGEL_NAMEN.Contains($g)) { $REGEL_NAMEN[$g] } else { T '(unbekannte Regel)' }
            $b = Neues-Bauteil $REGEL_XAML
            $z = @{
                Guid = $g; Name = $name; Alt = $modus; Rahmen = $b
                Punkt = $b.FindName('Punkt'); NameText = $b.FindName('Name')
                Geaendert = $b.FindName('Geaendert'); GeaendertText = $b.FindName('GeaendertText'); Modus = $b.FindName('Modus')
            }
            $z.NameText.Text = $name
            $z.NameText.ToolTip = $name   # lange Namen werden abgeschnitten, wenn „bisher“ danebensteht
            $b.FindName('Guid').Text = $g
            foreach ($m in $MODI) {
                $eintrag = New-Object Windows.Controls.ComboBoxItem
                $eintrag.Content = $MODUS_TEXT[$m]
                $eintrag.Tag = $m
                [void]$z.Modus.Items.Add($eintrag)
            }
            $z.Modus.SelectedIndex = [array]::IndexOf($MODI, $modus)
            $z.Modus.Tag = $g
            $z.Modus.Add_SelectionChanged({
                if ($script:Laedt) { return }
                Zeichne-Zeile $script:Zeilen[[string]$this.Tag]
                Zeichne-RegelLeiste
            })
            $script:Zeilen[$g] = $z
            [void]$RegelStapel.Children.Add($b)
            Zeichne-Zeile $z
        }
    } finally { $script:Laedt = $false }
    Zeichne-RegelLeiste
}

function Aktion-Uebernehmen {
    $aend = @(Hole-Aenderungen)
    if (-not $aend.Count) { return }
    $text = (@($aend | ForEach-Object { "$($_.Name):  $($MODUS_TEXT[$_.Alt])  →  $($MODUS_TEXT[$_.Neu])" }) -join "`n")
    $kopf = if ($aend.Count -eq 1) { T 'Diese Änderung schreiben?' } else { T 'Diese {0} Änderungen schreiben?' $aend.Count }
    if (-not (Zeige-Meldung -Art Frage -Kopf $kopf -Text $text -Ja (T 'Übernehmen') -Nein (T 'Abbrechen'))) { return }

    $fehler = @(Schreibe-AsrAenderungen $aend)
    Lade-Regeln
    Zeichne-Untertitel
    if ($fehler.Count) {
        Melde (T 'Nicht alle Änderungen wurden übernommen.')
        [void](Zeige-Meldung -Art Warnung -Kopf (T 'Nicht alles hat geklappt') -Text ($fehler -join "`n`n"))
    } else {
        Melde $(if ($aend.Count -eq 1) { T '1 Änderung geschrieben und gegengeprüft.' } else { T '{0} Änderungen geschrieben und gegengeprüft.' $aend.Count })
    }
}

$BtnNeuLaden.Add_Click({ try { Lade-Regeln; Zeichne-Untertitel; Melde (T 'Regeln neu geladen.') } catch { Zeige-Fehler $_.Exception.Message } })
$BtnVerwerfen.Add_Click({ try { Lade-Regeln; Melde (T 'Änderungen verworfen.') } catch { Zeige-Fehler $_.Exception.Message } })
$BtnUebernehmen.Add_Click({ try { Aktion-Uebernehmen } catch { Zeige-Fehler $_.Exception.Message } })

# ---------------------------------------------------------------- Reiter 2: Ausnahmen

$BEREICH_XAML = @'
<Border {{NS}} Style="{DynamicResource Kasten}" Padding="16,12,10,10">
    <Grid>
        <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
        <Grid Margin="0,0,6,0">
            <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
            <StackPanel VerticalAlignment="Center" Margin="0,0,12,0">
                <TextBlock x:Name="Titel" FontSize="14.5" FontWeight="SemiBold" TextTrimming="CharacterEllipsis"/>
                <TextBlock x:Name="Text" Foreground="{DynamicResource Gedaempft}" FontSize="12" Margin="0,2,0,0" TextTrimming="CharacterEllipsis"/>
            </StackPanel>
            <StackPanel x:Name="Knoepfe" Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center"/>
        </Grid>
        <Grid Grid.Row="1" Margin="-10,8,0,0">
            <ListBox x:Name="Liste" Background="Transparent" BorderThickness="0" Padding="0" Foreground="{DynamicResource Text}"
                     ItemContainerStyle="{DynamicResource Eintrag}" ScrollViewer.HorizontalScrollBarVisibility="Disabled"
                     ScrollViewer.CanContentScroll="False"/>
            <TextBlock x:Name="Leer" Text="{{T:Keine Einträge}}" Foreground="{DynamicResource Gedaempft}" Margin="10,6,0,0" Visibility="Collapsed"/>
        </Grid>
    </Grid>
</Border>
'@

$KNOPF_XAML = @'
<Button {{NS}} Style="{DynamicResource Knopf}" Height="32" Padding="11,0" Margin="6,0,0,0">
    <StackPanel Orientation="Horizontal">
        <TextBlock x:Name="Zeichen" Style="{DynamicResource Zeichen}" FontSize="13" Margin="0,1,7,0"/>
        <TextBlock x:Name="Text" VerticalAlignment="Center"/>
    </StackPanel>
</Button>
'@

$script:Bereiche = @{}   # Eigenschaft -> @{ Art; Liste; Leer }

function Neuer-Knopf([int]$Zeichen, [string]$Text, [string]$Eig, [string]$Hinweis, [scriptblock]$Klick) {
    $k = Neues-Bauteil $KNOPF_XAML
    $k.FindName('Zeichen').Text = [string][char]$Zeichen
    $k.FindName('Text').Text = $Text
    $k.Tag = $Eig
    $k.ToolTip = $Hinweis
    $k.Add_Click($Klick)
    $k
}

function Lade-Ausnahmen {
    foreach ($a in $ARTEN) {
        $b = $script:Bereiche[$a.Eig]
        $b.Liste.Items.Clear()
        foreach ($w in @(Hole-Ausnahmen $a.Eig)) { [void]$b.Liste.Items.Add($w) }
        $b.Leer.Visibility = if ($b.Liste.Items.Count) { 'Collapsed' } else { 'Visible' }
    }
}

function Aendere-Ausnahme([string]$Eig, [string]$Wert, [bool]$Hinzu) {
    $art = $script:Bereiche[$Eig].Art
    if ($Hinzu) {
        if (@(Hole-Ausnahmen $Eig) -contains $Wert) { Melde (T 'Schon eingetragen: {0}' $Wert); return }
        $ok = Zeige-Meldung -Art $(if ($art.Heikel) { 'Warnung' } else { 'Frage' }) -Kopf (T 'Ausnahme eintragen?') -Ja (T 'Eintragen') -Nein (T 'Abbrechen') `
            -Text "$Wert`n`n$($art.Titel): $($art.Text)"
    } else {
        $ok = Zeige-Meldung -Art Frage -Kopf (T 'Ausnahme entfernen?') -Ja (T 'Entfernen') -Nein (T 'Abbrechen') -Text "$Wert`n`n$($art.Titel)"
    }
    if (-not $ok) { return }
    $fehler = Setze-Ausnahme $Eig $Wert $Hinzu
    Lade-Ausnahmen
    Zeichne-Untertitel
    if ($fehler) { Zeige-Fehler $fehler }
    else { Melde $(if ($Hinzu) { T 'Ausnahme eingetragen: {0}' $Wert } else { T 'Ausnahme entfernt: {0}' $Wert }) }
}

# Kleiner Dialog: Pfad eintippen oder einfügen (z. B. wenn der Dateidialog die gesperrte Datei nicht öffnet)
$PFAD_XAML = @'
<Window {{Kopf}} Title="{{T:Pfad eintragen}}" Width="640" SizeToContent="Height" ResizeMode="NoResize" ShowInTaskbar="False"
        Background="{DynamicResource Bg}" Foreground="{DynamicResource Text}">
    <Window.Resources>{{Ressourcen}}</Window.Resources>
    <Grid Background="{StaticResource Bg}">
        <StackPanel Margin="24,22,24,20">
            <TextBlock x:Name="Kopfzeile" FontSize="16" FontWeight="SemiBold" TextWrapping="Wrap"/>
            <TextBlock Text="{{T:Pfad eines Ordners oder einer Datei, z. B. C:\Tools\Beispiel.exe}}" Foreground="{StaticResource Gedaempft}" Margin="0,6,0,12"/>
            <TextBox x:Name="Pfad" Style="{StaticResource Eingabe}"/>
            <StackPanel Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,22,0,0">
                <Button x:Name="BtnNein" Style="{StaticResource Knopf}" Content="{{T:Abbrechen}}" MinWidth="104" Height="38" IsCancel="True"/>
                <Button x:Name="BtnJa" Style="{StaticResource KnopfHaupt}" Content="{{T:Weiter}}" MinWidth="104" Margin="8,0,0,0" IsDefault="True"/>
            </StackPanel>
        </StackPanel>
    </Grid>
</Window>
'@

function Frage-Pfad([string]$Titel) {
    $f = Neues-Fenster $PFAD_XAML
    $f.Tag = $false
    $f.FindName('Kopfzeile').Text = $Titel
    $feld = $f.FindName('Pfad')
    $f.FindName('BtnJa').Add_Click($SCHLIESSE_JA)
    $f.FindName('BtnNein').Add_Click($SCHLIESSE_NEIN)
    [Windows.Input.FocusManager]::SetFocusedElement($f, $feld)
    Oeffne-Dialog $f
    if (-not $f.Tag) { return $null }
    $p = $feld.Text.Trim().Trim('"')
    if (-not $p) { return $null }
    if (-not (Test-Path -LiteralPath $p)) {
        if (-not (Zeige-Meldung -Art Warnung -Kopf (T 'Den Pfad gibt es nicht') -Text "$p`n`n$(T 'Trotzdem eintragen?')" -Ja (T 'Trotzdem') -Nein (T 'Abbrechen'))) { return $null }
    }
    $p
}

$SPERREN_XAML = @'
<Window {{Kopf}} Title="{{T:Zuletzt gesperrte Programme}}" Width="820" Height="520" MinWidth="620" MinHeight="360" ShowInTaskbar="False"
        Background="{DynamicResource Bg}" Foreground="{DynamicResource Text}">
    <Window.Resources>
        {{Ressourcen}}
        <DataTemplate x:Key="SperrVorlage">
            <Grid>
                <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
                <StackPanel VerticalAlignment="Center">
                    <TextBlock Text="{Binding Pfad}" FontWeight="SemiBold" TextTrimming="CharacterEllipsis" ToolTip="{Binding Pfad}"/>
                    <TextBlock Text="{Binding Regel}" Foreground="{StaticResource Gedaempft}" FontSize="12.5" Margin="0,3,0,0" TextTrimming="CharacterEllipsis"/>
                </StackPanel>
                <StackPanel Grid.Column="1" VerticalAlignment="Center" Margin="18,0,2,0">
                    <TextBlock Text="{Binding Zuletzt}" HorizontalAlignment="Right"/>
                    <TextBlock Text="{Binding Anzahl}" Foreground="{StaticResource Gedaempft}" FontSize="12" HorizontalAlignment="Right" Margin="0,3,0,0"/>
                </StackPanel>
            </Grid>
        </DataTemplate>
    </Window.Resources>
    <Grid Background="{StaticResource Bg}">
        <Grid Margin="24,22,24,20">
            <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
            <StackPanel>
                <TextBlock Text="{{T:Zuletzt gesperrte Programme}}" FontFamily="Segoe UI Variable Display, Segoe UI" FontSize="19" FontWeight="SemiBold"/>
                <TextBlock Text="{{T:Von den ASR-Regeln in den letzten 14 Tagen gesperrt oder gemeldet.}}" Foreground="{StaticResource Gedaempft}" Margin="0,2,0,0"/>
            </StackPanel>
            <ListBox x:Name="Liste" Grid.Row="1" Margin="0,16,0,0" Background="Transparent" BorderThickness="0" Padding="0"
                     ItemContainerStyle="{StaticResource Karte}" ItemTemplate="{StaticResource SperrVorlage}" Foreground="{StaticResource Text}"
                     ScrollViewer.HorizontalScrollBarVisibility="Disabled" ScrollViewer.CanContentScroll="False"/>
            <Grid Grid.Row="2" Margin="0,12,0,0">
                <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
                <TextBlock TextWrapping="Wrap" Foreground="{StaticResource Gedaempft}" FontSize="12" VerticalAlignment="Center" Margin="2,0,16,0"
                           Text="{{T:Nur Programme freigeben, die du kennst und selbst gestartet hast.}}"/>
                <StackPanel Grid.Column="1" Orientation="Horizontal">
                    <Button x:Name="BtnNein" Style="{StaticResource Knopf}" Content="{{T:Abbrechen}}" MinWidth="104" Height="38" IsCancel="True"/>
                    <Button x:Name="BtnJa" Style="{StaticResource KnopfHaupt}" Content="{{T:Als Ausnahme eintragen}}" Margin="8,0,0,0" IsDefault="True" IsEnabled="False"/>
                </StackPanel>
            </Grid>
        </Grid>
    </Grid>
</Window>
'@

function Waehle-Gesperrtes {
    $gruppen = @(Hole-Gesperrte 14)
    if (-not $gruppen.Count) {
        [void](Zeige-Meldung -Kopf (T 'Nichts gesperrt') -Text (T 'In den letzten 14 Tagen hat Defender kein Programm per ASR gesperrt.'))
        return $null
    }
    $f = Neues-Fenster $SPERREN_XAML
    $f.Tag = $false
    $liste = $f.FindName('Liste')
    $zeilen = New-Object System.Collections.ArrayList
    foreach ($g in $gruppen) {
        $s = New-Object DefenderRegeln.Sperre
        $s.Pfad = [string]$g.Pfad
        $s.Regel = [string]$g.Regel
        $s.Anzahl = if ($g.Anzahl -eq 1) { T '1 Mal' } else { T '{0} Mal' $g.Anzahl }
        $s.Zuletzt = Zeige-Datum $g.Zuletzt 'dd.MM. HH:mm' 'g'
        [void]$zeilen.Add($s)
    }
    $liste.ItemsSource = $zeilen
    $knopfJa = $f.FindName('BtnJa')
    $knopfJa.Add_Click($SCHLIESSE_JA)
    $f.FindName('BtnNein').Add_Click($SCHLIESSE_NEIN)
    $liste.Add_SelectionChanged({ [Windows.Window]::GetWindow($this).FindName('BtnJa').IsEnabled = ($null -ne $this.SelectedItem) })
    $liste.Add_MouseDoubleClick({ if ($this.SelectedItem) { $w = [Windows.Window]::GetWindow($this); $w.Tag = $true; $w.Close() } })
    Oeffne-Dialog $f
    if (-not $f.Tag -or $null -eq $liste.SelectedItem) { return $null }
    $liste.SelectedItem.Pfad
}

function Aktion-Ordner([string]$Eig) {
    Add-Type -AssemblyName System.Windows.Forms
    $d = New-Object Windows.Forms.FolderBrowserDialog
    $d.Description = (T 'Ordner für die Ausnahme auswählen')
    if ($d.ShowDialog() -eq 'OK') { Aendere-Ausnahme $Eig $d.SelectedPath $true }
}

function Aktion-Datei([string]$Eig) {
    $d = New-Object Microsoft.Win32.OpenFileDialog
    $d.Title = (T 'Datei für die Ausnahme auswählen')
    $d.Filter = if ($script:Bereiche[$Eig].Art.Ordner) { T 'Alle Dateien (*.*)|*.*' } else { T 'Programme (*.exe)|*.exe|Alle Dateien (*.*)|*.*' }
    if ($d.ShowDialog($Fenster)) { Aendere-Ausnahme $Eig $d.FileName $true }
}

function Aktion-Entfernen([string]$Eig) {
    $sel = $script:Bereiche[$Eig].Liste.SelectedItem
    if (-not $sel) { Melde (T 'Bitte erst einen Eintrag markieren.'); return }
    Aendere-Ausnahme $Eig ([string]$sel) $false
}

$nr = 0
foreach ($a in $ARTEN) {
    $b = Neues-Bauteil $BEREICH_XAML
    $b.FindName('Titel').Text = $a.Titel
    $b.FindName('Text').Text = $a.Text
    $knoepfe = $b.FindName('Knoepfe')
    if ($a.Ordner) {
        [void]$knoepfe.Children.Add((Neuer-Knopf 0xE8B7 (T 'Ordner') $a.Eig (T 'Ordner auswählen und eintragen') { try { Aktion-Ordner ([string]$this.Tag) } catch { Zeige-Fehler $_.Exception.Message } }))
    }
    [void]$knoepfe.Children.Add((Neuer-Knopf 0xE8A5 $a.DateiText $a.Eig (T 'Datei auswählen und eintragen') { try { Aktion-Datei ([string]$this.Tag) } catch { Zeige-Fehler $_.Exception.Message } }))
    [void]$knoepfe.Children.Add((Neuer-Knopf 0xE70F (T 'Pfad') $a.Eig (T 'Pfad eintippen oder einfügen') {
        try { $p = Frage-Pfad $script:Bereiche[[string]$this.Tag].Art.Titel; if ($p) { Aendere-Ausnahme ([string]$this.Tag) $p $true } } catch { Zeige-Fehler $_.Exception.Message }
    }))
    if ($a.Sperren) {
        [void]$knoepfe.Children.Add((Neuer-Knopf 0xE72E (T 'Aus Sperren') $a.Eig (T 'Ein zuletzt gesperrtes Programm auswählen') {
            try { $p = Waehle-Gesperrtes; if ($p) { Aendere-Ausnahme ([string]$this.Tag) $p $true } } catch { Zeige-Fehler $_.Exception.Message }
        }))
    }
    [void]$knoepfe.Children.Add((Neuer-Knopf 0xE74D (T 'Entfernen') $a.Eig (T 'Markierten Eintrag entfernen (Entf)') { try { Aktion-Entfernen ([string]$this.Tag) } catch { Zeige-Fehler $_.Exception.Message } }))

    $liste = $b.FindName('Liste')
    $liste.Tag = $a.Eig
    $liste.Add_KeyDown({ if ($_.Key -eq 'Delete' -and $this.SelectedItem) { try { Aktion-Entfernen ([string]$this.Tag) } catch { Zeige-Fehler $_.Exception.Message }; $_.Handled = $true } })
    $script:Bereiche[$a.Eig] = @{ Art = $a; Liste = $liste; Leer = $b.FindName('Leer') }

    if ($nr -lt $ARTEN.Count - 1) { $b.Margin = New-Object Windows.Thickness(0, 0, 0, 10) }
    [Windows.Controls.Grid]::SetRow($b, $nr)
    [void]$SeiteAusnahmen.Children.Add($b)
    $nr++
}

# ---------------------------------------------------------------- Reiter 3: Logs (nutzt Defender-Logs.ps1)

$LOG_SKRIPT = Join-Path $PSScriptRoot 'Defender-Logs.ps1'
$LOG_FARBEN = @{ 'Yellow' = 'WarnFg'; 'DarkYellow' = 'WarnFg'; 'Red' = 'FehlerFg'; 'Green' = 'OkFg'; 'Cyan' = 'Akzent'; 'DarkGray' = 'Gedaempft' }
$script:LogsGeladen = $false

foreach ($t in 1, 7, 14, 30, 90, 365) {
    $e = New-Object Windows.Controls.ComboBoxItem
    $e.Content = if ($t -eq 1) { T '1 Tag' } else { T '{0} Tage' $t }
    $e.Tag = $t
    [void]$LogTage.Items.Add($e)
}
$LogTage.SelectedIndex = 1

# Führt Defender-Logs.ps1 aus und liefert dessen Zeilen als Objekte mit Text, Farbe, OhneUmbruch.
# Write-Host landet im Informationsstrom (6) und behält dort seine Farbe.
function Hole-LogZeilen([int]$Tage, [bool]$Merken) {
    if (-not (Test-Path -LiteralPath $LOG_SKRIPT)) { throw (T 'Defender-Logs.ps1 fehlt neben diesem Skript: {0}' $LOG_SKRIPT) }
    # Das Log-Skript läuft auch allein in der Konsole – deshalb hier ohne die strengen Einstellungen dieses Skripts
    Set-StrictMode -Off
    $ErrorActionPreference = 'Continue'
    $ausgabe = & $LOG_SKRIPT -Tage $Tage -OhneNeustart -OhneMerken:(-not $Merken) -Sprache $script:SpracheAktiv 6>&1 2>&1
    foreach ($z in $ausgabe) {
        $text = "$z"; $farbe = ''; $ohne = $false
        if ($z -is [System.Management.Automation.InformationRecord] -and $z.MessageData -is [System.Management.Automation.HostInformationMessage]) {
            $m = $z.MessageData
            $text = [string]$m.Message
            $ohne = [bool]$m.NoNewLine
            if ($null -ne $m.ForegroundColor) { $farbe = [string]$m.ForegroundColor }
        } elseif ($z -is [System.Management.Automation.ErrorRecord]) { $farbe = 'Red' }
        [pscustomobject]@{ Text = $text.TrimEnd(); Farbe = $farbe; OhneUmbruch = $ohne }
    }
}

function Zeige-LogZeilen($Zeilen) {
    $doc = New-Object Windows.Documents.FlowDocument
    $doc.PagePadding = New-Object Windows.Thickness(0)
    $absatz = New-Object Windows.Documents.Paragraph
    $absatz.Margin = New-Object Windows.Thickness(0)
    $absatz.LineHeight = 18
    $laengste = 40
    foreach ($z in @($Zeilen)) {
        $lauf = New-Object Windows.Documents.Run ([string]$z.Text)
        if ($z.Farbe -and $LOG_FARBEN.ContainsKey($z.Farbe)) { $lauf.Foreground = $Fenster.FindResource($LOG_FARBEN[$z.Farbe]) }
        if ($z.Text -cmatch '^=== ') { $lauf.FontWeight = 'SemiBold' }
        $absatz.Inlines.Add($lauf)
        if (-not $z.OhneUmbruch) { $absatz.Inlines.Add((New-Object Windows.Documents.LineBreak)) }
        if ($z.Text.Length -gt $laengste) { $laengste = $z.Text.Length }
    }
    $doc.Blocks.Add($absatz)
    # feste Seitenbreite = kein Zeilenumbruch, dafür waagerechter Rollbalken
    $doc.PageWidth = [Math]::Max(600, $laengste * 7.8 + 40)
    $LogText.Document = $doc
    $LogText.ScrollToHome()
}

function Lade-Logs([bool]$Merken = $true) {
    $Fenster.Cursor = [Windows.Input.Cursors]::Wait
    try {
        $tage = [int]$LogTage.SelectedItem.Tag
        $zeilen = @(Hole-LogZeilen $tage $Merken)
        Zeige-LogZeilen $zeilen
        $script:LogsGeladen = $true
        Melde $(if ($tage -eq 1) { T 'Logs der letzten 24 Stunden geladen.' } else { T 'Logs der letzten {0} Tage geladen.' $tage })
    } catch {
        Zeige-LogZeilen @([pscustomobject]@{ Text = (T 'Fehler: {0}' $_.Exception.Message); Farbe = 'Red'; OhneUmbruch = $false })
    } finally { $Fenster.Cursor = $null }
}

$BtnLog.Add_Click({ Lade-Logs })

# ---------------------------------------------------------------- Reiter, Tasten, Start

function Zeichne-Untertitel {
    $aktiv = 0
    foreach ($z in $script:Zeilen.Values) { if ($z.Alt -ne $KEIN_MODUS -and $z.Alt -ne 'Aus') { $aktiv++ } }
    $ausn = 0
    foreach ($b in $script:Bereiche.Values) { $ausn += $b.Liste.Items.Count }
    $Untertitel.Text = (T '{0} von {1} Regeln aktiv · {2}' $aktiv $script:Zeilen.Count $(if ($ausn -eq 1) { T '1 Ausnahme' } else { T '{0} Ausnahmen' $ausn }))
}

function Zeige-Seite {
    $SeiteRegeln.Visibility    = if ($ReiterRegeln.IsChecked) { 'Visible' } else { 'Collapsed' }
    $SeiteAusnahmen.Visibility = if ($ReiterAusnahmen.IsChecked) { 'Visible' } else { 'Collapsed' }
    $SeiteLogs.Visibility      = if ($ReiterLogs.IsChecked) { 'Visible' } else { 'Collapsed' }
    # Logs erst laden, wenn der Reiter geöffnet wird (sonst zählt "NEU" schon beim Start als gesehen)
    if ($ReiterLogs.IsChecked -and -not $script:LogsGeladen -and -not $OhneAnzeige) { Lade-Logs }
}
foreach ($r in $ReiterRegeln, $ReiterAusnahmen, $ReiterLogs) { $r.Add_Checked({ Zeige-Seite }) }

$Fenster.Add_KeyDown({
    if ($_.Key -ne 'F5') { return }
    try {
        if ($ReiterLogs.IsChecked) { Lade-Logs }
        elseif ($ReiterAusnahmen.IsChecked) { Lade-Ausnahmen; Zeichne-Untertitel; Melde (T 'Ausnahmen neu geladen.') }
        else { Lade-Regeln; Zeichne-Untertitel; Melde (T 'Regeln neu geladen.') }
    } catch { Zeige-Fehler $_.Exception.Message }
})

$Fenster.Add_Closing({
    $n = @(Hole-Aenderungen).Count
    if ($n -gt 0) {
        $weg = Zeige-Meldung -Art Frage -Kopf (T 'Ungespeicherte Änderungen') -Ja (T 'Schließen') -Nein (T 'Zurück') `
            -Text $(if ($n -eq 1) { T '1 geänderte Regel wurde noch nicht übernommen. Trotzdem schließen?' } else { T '{0} geänderte Regeln wurden noch nicht übernommen. Trotzdem schließen?' $n })
        if (-not $weg) { $_.Cancel = $true; $script:NeuStarten = $false }
    }
})

# ---------------------------------------------------------------- Sprachwahl

$script:NeuStarten = $false

foreach ($s in @(@('auto', (T 'Automatisch')), @('de', 'Deutsch'), @('en', 'English'))) {
    $e = New-Object Windows.Controls.ComboBoxItem
    $e.Tag = $s[0]
    $e.Content = $s[1]
    [void]$FeldSprache.Items.Add($e)
    if ($s[0] -eq $script:SpracheWahl) { $FeldSprache.SelectedItem = $e }
}

# Alle Texte entstehen beim Aufbau; eine andere Sprache braucht deshalb einen Neustart des Programms
function Aktion-Sprache {
    $wahl = [string]$FeldSprache.SelectedItem.Tag
    if ($wahl -eq $script:SpracheWahl) { return }
    Speichere-Sprache $wahl
    $script:SpracheWahl = $wahl
    Melde (T 'Sprachwahl gespeichert.')
    if ((Loese-Sprache $wahl) -eq $script:SpracheAktiv) { return }
    if (Zeige-Meldung -Art Frage -Kopf (T 'Sprache geändert') -Text (T 'Die neue Sprache gilt ab dem nächsten Start. Jetzt neu starten?') -Ja (T 'Neu starten') -Nein (T 'Später')) {
        $script:NeuStarten = $true
        $Fenster.Close()
    }
}
# erst nach dem Zuklappen des Auswahlfelds fragen
$FeldSprache.Add_SelectionChanged({
    [void]$Fenster.Dispatcher.BeginInvoke([Action]{ try { Aktion-Sprache } catch { Zeige-Fehler $_.Exception.Message } })
})

# ---------------------------------------------------------------- Start

if (-not (Test-Erhoeht)) { $AdminHinweis.Visibility = 'Visible' }
Lade-Regeln
Lade-Ausnahmen
Zeichne-Untertitel
Melde (T 'Bereit.')

if (-not $OhneAnzeige) {
    [void]$Fenster.ShowDialog()
    # läuft schon mit Adminrechten, deshalb ohne weitere Abfrage
    if ($script:NeuStarten) {
        Start-Process -FilePath (Get-Process -Id $PID).Path -WindowStyle Hidden -ArgumentList @(
            '-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', "`"$PSCommandPath`"", '-Design', $Design)
    }
}
