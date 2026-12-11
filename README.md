# windows-login-monitor

[![tests](https://github.com/yaseenselemane/windows-login-monitor/actions/workflows/tests.yml/badge.svg)](https://github.com/yaseenselemane/windows-login-monitor/actions/workflows/tests.yml)

A small Python detection tool that reads the Windows Security event log and flags suspicious logins. It works like one rule pack in a SIEM. Each alert is mapped to its **MITRE ATT&CK** technique and explained in plain English. Everything is shown on an interactive dashboard that runs offline.

![Dashboard showing the sample attack](docs/dashboard.png)

*The dashboard with the bundled sample log: a made-up night-time attack.*

## What it detects

| Alert | Severity | MITRE ATT&CK | Windows event | Why it matters |
|---|---|---|---|---|
| Brute force | HIGH | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing | 4625 x5 for one account, each within 5 min | Someone, or a bot, is guessing a password |
| Password spraying | HIGH | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying | 4625 for 3+ accounts from one IP | One common password tried on many accounts, to stay under lockout limits |
| Login after failures | HIGH | [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force | 4624 after 3+ failures in 10 min | Either a typo or a guessed password. Worth checking which |
| Added to Administrators | HIGH | [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation | 4732 to group S-1-5-32-544 | Attackers give themselves full control and a way back in |
| Security log cleared | HIGH | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) Clear Windows Event Logs | 1102 | Wiping the log hides what happened. Never routine |
| New local account | MEDIUM | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Local Account | 4720 | A backdoor account is a classic way to keep access |
| Off-hours login | MEDIUM | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts | 4624 between 00:00 and 05:00 | Stolen passwords often get used while the owner sleeps |
| Remote Desktop login | MEDIUM | [T1021.001](https://attack.mitre.org/techniques/T1021/001/) RDP | 4624 with logon type 10 | Normal if you use RDP, a red flag if you don't |

Failed logins also show *why* they failed (wrong password, account does not exist, locked out and so on), using the 4625 status codes.

## The dashboard

One HTML file with the data built in. No server, no internet, no libraries.

- **Filters:** last 24 hours, last 7 days or everything, by account, failed logins only.
- **Timeline:** failed and successful logins per hour (or per 6 hours over long ranges). Hover a bar for the numbers. Click it to list its events.
- **Alerts:** severity, what happened, why it matters, and a link to the MITRE technique. **Show events** lists the exact log entries behind the alert.
- **Events table:** time, event, account, source IP, logon type and failure reason.

## Run it

Needs Windows 10/11 and Python 3.10+. Nothing to install.

```powershell
git clone https://github.com/yaseenselemane/windows-login-monitor
cd windows-login-monitor
python login_monitor.py
```

Or double-click **`Monitor.bat`**.

Windows only lets administrators read the Security log, so a **Windows admin prompt** appears. The tool uses admin rights for one step only: exporting the last 7 days of matching events to `reports/security-export.evtx` with `wevtutil`. The analysis and the dashboard then run as your normal user.

Try it without admin rights on the bundled sample attack:

```powershell
python login_monitor.py --file samples/sample-security-log.xml
```

| Option | What it does |
|---|---|
| `--days 30` | Read more of the live log (default 7) |
| `--file x.evtx` | Analyse an exported log (`.evtx`, or `.xml` from `wevtutil qe /f:xml`) |
| `--out folder` | Where to write the dashboard and JSON (default `reports/`) |
| `--no-browser` | Don't open the dashboard |

`reports/` is gitignored because it holds real account names from your PC.

## Testing it safely

To check detection on a real machine without touching a real account, try a few logins to your own PC as a made-up user. The account doesn't exist, so nothing can be locked out:

```powershell
foreach ($i in 1..6) { net use \\127.0.0.1\IPC$ /user:lm-test-user WrongPass$i }
```

Running the monitor afterwards raises **brute force** (6 failures for `lm-test-user`, reason "Account does not exist"). Using two more made-up names from the same source also raises **password spraying**. That's how the tool was tested on a Windows 11 laptop.

If no failed logins show up at all, failed-logon auditing may be off. Check with `auditpol /get /subcategory:"Logon"` in an admin terminal.

## How it's built

- `login_monitor.py`: exports the log with `wevtutil`, parses the event XML with `xml.etree`, runs the detection rules, and writes the dashboard and JSON. Standard library only.
- `dashboard.html`: the dashboard template (vanilla JS and SVG). All log text is inserted with `textContent`, and `</` is escaped in the embedded JSON, so a hostile username can't inject script.
- Noise filtering: service, machine (`PC$`) and system logons (`SYSTEM`, `DWM-*`, `UMFD-*`) are dropped before detection.
- Local accounts added to a group are logged with only a SID. The tool resolves it to a name using the matching account-creation event.
- `samples/sample-security-log.xml`: a made-up attack story, generated by `tools/make_sample.py`.

Run the tests (parsing, every rule, thresholds, time zones, script-injection safety):

```powershell
python -m unittest -v
```

## Limits

- It's a point-in-time check, not a live agent. Run it on demand, or with Task Scheduler.
- It sees what this PC logs. Rolled-over or cleared logs are gone, which is exactly why log clearing is a HIGH alert.
- Thresholds are simple fixed numbers (top of `login_monitor.py`). A real SIEM would learn each user's normal pattern.

## Ethics

Only analyse logs from computers you own or are authorised to monitor.
