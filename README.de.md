# Defender-Regeln

[English](README.md) | **Deutsch**

Zeigt und ändert die Einstellungen von Microsoft Defender, die Windows selbst nur umständlich anbietet:

- **ASR-Regeln** – Modus je Regel (Nicht konfiguriert, Aus, Audit, Warnen, Blockieren). Änderungen werden
  erst mit „Übernehmen“ geschrieben und danach gegen Defender gegengeprüft.
- **Ausnahmen** – ASR-Ausnahmen, Virenscan-Ausnahmen für Ordner/Dateien und für Prozesse. Eintragen über
  Ordner- oder Dateiauswahl, eingetippten Pfad oder (bei ASR) aus den zuletzt gesperrten Programmen.
- **Logs** – Funde, ASR-Treffer, Scans und Änderungen an den Einstellungen; was seit dem letzten Aufruf
  dazugekommen ist, steht mit „NEU“ davor.

## Portabel

Der Ordner lässt sich beliebig verschieben oder auf einen anderen Rechner kopieren. Nichts wird
installiert, nichts in die Registrierung geschrieben. Gebraucht wird nur, was Windows mitbringt
(Windows PowerShell 5.1); mit PowerShell 7 läuft es ebenfalls.

| Datei | Zweck |
|---|---|
| `Defender-Regeln starten.cmd` | Start per Doppelklick (fragt einmal nach Adminrechten) |
| `Verknuepfung-anlegen.cmd` | legt die Verknüpfung im Startmenü an; `-Desktop` für den Desktop, `-Entfernen` zum Löschen |
| `Defender-Regeln.ps1` | die Oberfläche |
| `Defender-Logs.ps1` | Auswertung der Logs; läuft auch allein in der Konsole (`-Tage 30`) |
| `verknuepfung.ps1` | wird von `Verknuepfung-anlegen.cmd` aufgerufen |
| `sprache.ps1` | Sprachwahl und englische Texte |
| `uebersetzung-pruefen.ps1` | prüft, ob jeder sichtbare Text übersetzt ist (ändert nichts) |
| `daten\letzter-Lauf.txt` | Zeitpunkt des letzten Blicks in die Logs (für die „NEU“-Markierung) |
| `daten\einstellungen.json` | gewählte Sprache |

**Nach dem Verschieben** einmal `Verknuepfung-anlegen.cmd` ausführen – die Verknüpfung merkt sich den
vollen Pfad.

## Oberfläche

- Hell oder dunkel nach der Windows-Einstellung für Apps (erzwingen: `-Design hell` bzw. `-Design dunkel`).
- Deutsch oder Englisch: folgt der Anzeigesprache von Windows (Deutsch → Deutsch, sonst Englisch). Umstellen
  unten rechts unter „Sprache / Language“ oder beim Start mit `-Sprache de` bzw. `-Sprache en`, z. B.
  `"Defender-Regeln starten.cmd" -Sprache en`. Meldungen und Protokolltexte, die Windows selbst liefert,
  bleiben in der Sprache von Windows.
- Geänderte Regeln sind gelb umrandet und zeigen den bisherigen Modus; der Knopf zählt die Änderungen.
- F5 lädt den sichtbaren Reiter neu, Entf entfernt die markierte Ausnahme.
- Der Start dauert einige Sekunden (PowerShell lädt die Fensterbibliotheken).

## Hinweise

- Braucht Adminrechte; ohne sie nimmt Defender keine Änderung an.
- Virenscan-Ausnahmen schalten den Schutz für den Pfad bzw. das Programm ganz ab – sparsam verwenden.
  ASR-Ausnahmen betreffen nur die ASR-Regeln.
- „Warnen“ kennt nicht jede Regel. Nimmt Defender einen Modus nicht an, meldet das die Gegenprüfung.


## Lizenz

MIT, siehe [LICENSE](LICENSE).
