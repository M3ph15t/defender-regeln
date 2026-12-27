# Defender-Regeln

**English** | [Deutsch](README.de.md)

"Defender rules": shows and changes the Microsoft Defender settings that Windows itself only offers in
cumbersome ways:

- **ASR rules** – mode for each attack surface reduction rule (Not configured, Off, Audit, Warn, Block).
  Changes are only written when you click "Apply", and are then verified against Defender.
- **Exclusions** – ASR exclusions, virus scan exclusions for folders/files and for processes. Add them with the
  folder or file picker, by typing a path or (for ASR) from the list of recently blocked programs.
- **Logs** – detections, ASR events, scans and changes to the settings; everything added since the last time
  you looked is marked "NEW".

The interface is available in English and German.

## Portable

You can move the folder anywhere or copy it to another PC. Nothing is installed and nothing is written to the
registry by the tool itself. It only needs what ships with Windows (Windows PowerShell 5.1); it also runs with
PowerShell 7.

| File | Purpose |
|---|---|
| `Defender-Regeln starten.cmd` | start by double-click (asks for administrator rights once) |
| `Verknuepfung-anlegen.cmd` | creates the Start menu shortcut; `-Desktop` for the desktop, `-Entfernen` to remove it |
| `Defender-Regeln.ps1` | the user interface |
| `Defender-Logs.ps1` | log evaluation; also runs on its own in the console (`-Tage 30` = 30 days) |
| `verknuepfung.ps1` | called by `Verknuepfung-anlegen.cmd` |
| `sprache.ps1` | language selection and English texts |
| `uebersetzung-pruefen.ps1` | checks that every visible text is translated (changes nothing) |
| `daten\letzter-Lauf.txt` | when you last looked at the logs (for the "NEW" mark) |
| `daten\einstellungen.json` | selected language |

**After moving the folder**, run `Verknuepfung-anlegen.cmd` once – the shortcut stores the full path.

## User interface

- Light or dark, following the Windows setting for apps (force it with `-Design hell` for light or
  `-Design dunkel` for dark).
- English or German, following the Windows display language (German → German, anything else → English).
  Change it at the bottom right under "Sprache / Language" or at startup with `-Sprache en` or `-Sprache de`,
  e.g. `"Defender-Regeln starten.cmd" -Sprache en`. Messages and log texts supplied by Windows itself stay in
  the Windows language.
- Changed rules have a yellow border and show the previous mode; the button counts the changes.
- F5 reloads the visible tab, Del removes the selected exclusion.
- Starting takes a few seconds (PowerShell loads the window libraries).

In English, the rules carry their
[official Microsoft names](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference).

## Notes

- Requires administrator rights; Defender does not accept changes without them.
- Virus scan exclusions turn protection off completely for that path or program – use them sparingly.
  ASR exclusions only affect the ASR rules.
- Not every rule supports "Warn". If Defender does not accept a mode, the verification reports it.

## License

MIT, see [LICENSE](LICENSE).
