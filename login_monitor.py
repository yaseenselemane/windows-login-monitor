"""windows-login-monitor: read the Windows Security log and flag suspicious logins.

Detects brute force, password spraying, a login right after failures, off-hours and RDP logins,
new accounts, users added to Administrators, and a cleared audit log. Each alert carries its
MITRE ATT&CK technique. Results go to an interactive HTML dashboard plus a JSON export.

Read-only: the tool never changes the log, accounts or audit settings.
"""
import argparse
import base64
import ctypes
import json
import subprocess
import webbrowser
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
EVENT_IDS = (4624, 4625, 4720, 4732, 1102)
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
ADMINS_SID = "S-1-5-32-544"

# Tunable thresholds
BRUTE_FAILS, BRUTE_GAP = 5, timedelta(minutes=5)     # 5+ failures for one account, each within 5 min of the last
SPRAY_USERS, SPRAY_GAP = 3, timedelta(minutes=10)    # 3+ different accounts failing from one source
AFTER_FAILS, AFTER_WINDOW = 3, timedelta(minutes=10)  # a success after 3+ failures in the 10 min before
OFF_HOURS = range(0, 5)                               # 00:00-04:59 local time

LOGON_TYPES = {2: "At the keyboard", 3: "Network", 7: "Unlock", 10: "Remote Desktop", 11: "Cached (offline)"}
FAIL_REASONS = {
    "0xc000006a": "Wrong password", "0xc0000064": "Account does not exist", "0xc0000234": "Account locked out",
    "0xc0000072": "Account disabled", "0xc000006f": "Outside allowed hours", "0xc0000071": "Password expired",
    "0xc0000193": "Account expired", "0xc0000070": "Not allowed from this computer", "0xc000015b": "Logon type not allowed",
}
NOT_HUMAN = {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON", "-", ""}

RULES = {
    "brute_force": ("HIGH", "T1110.001", "Brute Force: Password Guessing",
                    "Many wrong passwords for one account in a short time: someone, or something, is guessing."),
    "spraying": ("HIGH", "T1110.003", "Brute Force: Password Spraying",
                 "One source tried several different accounts. Attackers try one common password on many accounts to dodge lockouts."),
    "success_after_failures": ("HIGH", "T1110", "Brute Force",
                               "A successful login straight after several failures. If it was not you mistyping, the password may have been guessed."),
    "admin_added": ("HIGH", "T1098", "Account Manipulation",
                    "An account was added to Administrators. Attackers do this to keep full control of a machine."),
    "log_cleared": ("HIGH", "T1070.001", "Indicator Removal: Clear Windows Event Logs",
                    "The Security log was wiped. Attackers clear it to hide what they did, so this is never routine."),
    "account_created": ("MEDIUM", "T1136.001", "Create Account: Local Account",
                        "A new local account appeared. Make sure someone you trust made it on purpose."),
    "off_hours": ("MEDIUM", "T1078", "Valid Accounts",
                  "A login between midnight and 5 am. Stolen passwords often get used while the owner is asleep."),
    "rdp_logon": ("MEDIUM", "T1021.001", "Remote Services: Remote Desktop Protocol",
                  "Someone logged in over Remote Desktop. Fine if you use RDP; a red flag if you don't."),
}


# ---------- pure functions (unit tested) ----------

def build_query(days):
    ids = " or ".join(f"EventID={i}" for i in EVENT_IDS)
    return f"*[System[({ids}) and TimeCreated[timediff(@SystemTime) <= {days * 86400000}]]]"


def is_human(user):
    return user.upper() not in NOT_HUMAN and not user.endswith("$") and not user.upper().startswith(("DWM-", "UMFD-"))


def parse_time(stamp):
    """'2026-12-09T21:05:33.1234567Z' -> aware UTC datetime (Windows gives 7 fractional digits)."""
    base, _, frac = stamp.rstrip("Z").partition(".")
    return datetime.fromisoformat(base).replace(microsecond=int((frac + "000000")[:6]), tzinfo=timezone.utc)


def parse_events(xml_text):
    """Turn `wevtutil /f:xml` output into a sorted list of event dicts. Noise (service and machine logons) is dropped."""
    root = ET.fromstring(f"<Events>{xml_text}</Events>")
    events = []
    for ev in root.iter(f"{NS}Event"):
        eid = int(ev.find(f"{NS}System/{NS}EventID").text)
        stamp = ev.find(f"{NS}System/{NS}TimeCreated").get("SystemTime")
        data = {d.get("Name"): (d.text or "") for d in ev.iter(f"{NS}Data")}
        e = {"id": eid, "time": parse_time(stamp)}
        if eid in (4624, 4625):
            lt = int(data.get("LogonType", "0") or 0)
            user = data.get("TargetUserName", "")
            if lt not in LOGON_TYPES or not is_human(user):
                continue
            ip = data.get("IpAddress", "")
            e.update(user=user, ip="" if ip in ("-", "") else ip, logon_type=lt)
            if eid == 4625:
                code = data.get("SubStatus", "0x0").lower()
                code = data.get("Status", "").lower() if code in ("0x0", "0x00000000") else code
                e["reason"] = FAIL_REASONS.get(code, code)
        elif eid == 4720:
            e.update(user=data.get("TargetUserName", ""), sid=data.get("TargetSid", ""), by=data.get("SubjectUserName", ""))
        elif eid == 4732:
            member = data.get("MemberName", "")  # "-" for local accounts; only the SID is filled in
            e.update(user=data.get("MemberSid", "") if member in ("-", "") else member, group=data.get("TargetUserName", ""),
                     group_sid=data.get("TargetSid", ""), by=data.get("SubjectUserName", ""))
        elif eid == 1102:  # this one keeps its fields under UserData, in another namespace
            by = next((el.text for el in ev.iter() if el.tag.endswith("SubjectUserName")), "")
            e.update(user=by or "", by=by or "")
        events.append(e)
    names = {e["sid"]: e["user"] for e in events if e["id"] == 4720 and e["sid"]}
    for e in events:
        if e["id"] == 4732:
            e["user"] = names.get(e["user"], e["user"])
    return sorted(events, key=lambda e: e["time"])


def clusters(events, key, gap):
    """Group events by key into bursts where each event is within `gap` of the previous one."""
    groups, last = {}, {}
    for i, e in enumerate(events):
        k = key(e)
        if k in last and e["time"] - events[last[k]]["time"] <= gap:
            groups[k][-1].append(i)
        else:
            groups.setdefault(k, []).append([i])
        last[k] = i
    return [burst for bursts in groups.values() for burst in bursts]


def make_alert(rule, events, idx, **extra):
    severity, mitre, mitre_name, why = RULES[rule]
    times = [events[i]["time"] for i in idx]
    return {"rule": rule, "severity": severity, "mitre": mitre, "mitre_name": mitre_name, "why": why,
            "start": min(times), "end": max(times), "count": len(idx), "events": idx, **extra}


def detect(events, tz=None):
    """All alerts for a sorted event list. tz is the zone used for the off-hours rule (default: this PC's)."""
    alerts = []
    fails = [(i, e) for i, e in enumerate(events) if e["id"] == 4625]
    fail_events = [e for _, e in fails]
    to_global = lambda burst: [fails[j][0] for j in burst]

    for burst in clusters(fail_events, lambda e: e["user"].lower(), BRUTE_GAP):
        if len(burst) >= BRUTE_FAILS:
            first = fail_events[burst[0]]
            alerts.append(make_alert("brute_force", events, to_global(burst), title=f"{len(burst)} failed logins for {first['user']}",
                                     user=first["user"], ip=first["ip"]))
    with_ip = [j for j, e in enumerate(fail_events) if e["ip"]]
    for burst in clusters([fail_events[j] for j in with_ip], lambda e: e["ip"], SPRAY_GAP):
        burst = [with_ip[j] for j in burst]
        users = {fail_events[j]["user"].lower() for j in burst}
        if len(users) >= SPRAY_USERS:
            ip = fail_events[burst[0]]["ip"]
            alerts.append(make_alert("spraying", events, to_global(burst), title=f"{len(users)} accounts tried from {ip}",
                                     user="", ip=ip))

    used = set()  # failures already explained by an earlier success, so one burst gives one alert
    for i, e in enumerate(events):
        if e["id"] == 4624:
            before = [j for j, f in fails if f["user"].lower() == e["user"].lower()
                      and timedelta(0) <= e["time"] - f["time"] <= AFTER_WINDOW and j not in used]
            if len(before) >= AFTER_FAILS:
                used.update(before)
                alerts.append(make_alert("success_after_failures", events, before + [i], user=e["user"], ip=e["ip"],
                                         title=f"{e['user']} logged in after {len(before)} failures"))
            if e["logon_type"] in (2, 7, 10, 11) and e["time"].astimezone(tz).hour in OFF_HOURS:
                alerts.append(make_alert("off_hours", events, [i], user=e["user"], ip=e["ip"],
                                         title=f"{e['user']} logged in at {e['time'].astimezone(tz):%H:%M}"))
            if e["logon_type"] == 10:
                alerts.append(make_alert("rdp_logon", events, [i], user=e["user"], ip=e["ip"],
                                         title=f"Remote Desktop login: {e['user']}" + (f" from {e['ip']}" if e["ip"] else "")))
        elif e["id"] == 4720:
            alerts.append(make_alert("account_created", events, [i], user=e["user"], ip="",
                                     title=f"New account {e['user']} created by {e['by']}"))
        elif e["id"] == 4732 and e["group_sid"] == ADMINS_SID:
            alerts.append(make_alert("admin_added", events, [i], user=e["user"], ip="",
                                     title=f"{e['user']} added to Administrators by {e['by']}"))
        elif e["id"] == 1102:
            alerts.append(make_alert("log_cleared", events, [i], user=e["user"], ip="",
                                     title=f"Security log cleared by {e['user'] or 'unknown'}"))
    order = {"HIGH": 0, "MEDIUM": 1}
    return sorted(alerts, key=lambda a: (order[a["severity"]], -a["end"].timestamp()))


def to_json(obj):
    return json.dumps(obj, default=lambda o: o.isoformat() if isinstance(o, datetime) else str(o))


def render_dashboard(report, template):
    # "</" is escaped so text from the log can never close the <script> tag
    return template.replace("/*DATA*/null", to_json(report).replace("</", "<\\/"))


# ---------- I/O (talks to Windows) ----------

def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except AttributeError:
        return False


def export_security_log(days, out):
    """Export the matching Security events to an .evtx file. Asks for admin (UAC) if needed, just for this step."""
    out.parent.mkdir(parents=True, exist_ok=True)
    args = ["epl", "Security", str(out), f"/q:{build_query(days)}", "/ow:true"]
    if is_admin():
        result = subprocess.run(["wevtutil", *args], capture_output=True, text=True)
        ok = result.returncode == 0
    else:
        print("Reading the Security log needs admin rights. Click Yes on the Windows prompt.")
        arg_line = " ".join(f'"{a}"' if " " in a or "<" in a else a for a in args).replace("'", "''")
        ps = f"$p = Start-Process wevtutil -ArgumentList '{arg_line}' -Verb RunAs -Wait -WindowStyle Hidden -PassThru; exit $p.ExitCode"
        encoded = base64.b64encode(ps.encode("utf-16-le")).decode()
        ok = subprocess.run(["powershell", "-NoProfile", "-EncodedCommand", encoded], capture_output=True).returncode == 0
    if not ok or not out.exists():
        raise SystemExit("Could not export the Security log (admin prompt declined?). "
                         "You can also analyse an exported log with --file.")


def read_file(path):
    """XML text of events from an .evtx export or a saved wevtutil XML file."""
    if path.suffix.lower() == ".evtx":
        cmd = ["wevtutil", "qe", str(path), "/lf:true", "/f:xml"]
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace", check=True).stdout
    return path.read_text(encoding="utf-8")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Flag suspicious Windows logins and show them on a dashboard.")
    ap.add_argument("--days", type=int, default=7, help="how many days of the live log to read (default 7)")
    ap.add_argument("--file", help="analyse an exported log (.evtx, or .xml from wevtutil) instead of the live one")
    ap.add_argument("--out", default=str(HERE / "reports"), help="folder for the dashboard and JSON")
    ap.add_argument("--no-browser", action="store_true", help="don't open the dashboard when done")
    args = ap.parse_args(argv)

    out = Path(args.out)
    if args.file:
        source = Path(args.file)
        label = source.name
    else:
        source = out / "security-export.evtx"
        export_security_log(args.days, source)
        label = f"This PC, last {args.days} days"
    events = parse_events(read_file(source))
    alerts = detect(events)
    if not any(e["id"] == 4625 for e in events):
        print("Note: no failed logins (event 4625) found. If you expected some, failed-logon auditing may be off: "
              'check with  auditpol /get /subcategory:"Logon"  in an admin terminal.')

    now = datetime.now(timezone.utc)
    # time ranges count back from "now", or from the newest event when reading an old export
    anchor = events[-1]["time"] if args.file and events else now
    report = {"generated": now, "now": anchor, "source": label, "events": events, "alerts": alerts,
              "event_names": {"4624": "Login", "4625": "Failed login", "4720": "Account created",
                              "4732": "Added to group", "1102": "Log cleared"},
              "logon_types": LOGON_TYPES}
    out.mkdir(parents=True, exist_ok=True)
    stamp = now.astimezone().strftime("%Y%m%dT%H%M%S")
    (out / f"logins-{stamp}.json").write_text(to_json(report), encoding="utf-8")
    page = out / f"logins-{stamp}.html"
    page.write_text(render_dashboard(report, (HERE / "dashboard.html").read_text(encoding="utf-8")), encoding="utf-8")

    fails = sum(e["id"] == 4625 for e in events)
    print(f"{len(events)} events ({fails} failed logins), {len(alerts)} alerts:")
    for a in alerts:
        print(f"  [{a['severity']}] {a['mitre']}  {a['title']}  ({a['start'].astimezone():%Y-%m-%d %H:%M})")
    print(f"Dashboard: {page}")
    if not args.no_browser:
        webbrowser.open(page.as_uri())


if __name__ == "__main__":
    main()
