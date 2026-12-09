"""Write samples/sample-security-log.xml: a made-up attack story in wevtutil's XML format.

Normal logins by "alex" for a few days, then one night (times in UTC; 02:xx in South Africa):
password spraying from 192.168.50.77, brute force on alex, a Remote Desktop login as alex,
a new "support" account added to Administrators, and finally the Security log cleared.
"""
from datetime import datetime, timedelta
from pathlib import Path

NS = "http://schemas.microsoft.com/win/2004/08/events/event"
events = []


def add(eid, when, **data):
    events.append((eid, when, data))


def logon(when, user, lt, ip="-"):
    add(4624, when, TargetUserName=user, TargetDomainName="DESKTOP-SAMPLE", LogonType=lt, IpAddress=ip)


def fail(when, user, lt, ip="-", sub="0xc000006a"):
    add(4625, when, TargetUserName=user, TargetDomainName="DESKTOP-SAMPLE", Status="0xc000006d", SubStatus=sub,
        LogonType=lt, IpAddress=ip)


day0 = datetime(2026, 1, 9, 6, 30)
for d in range(6):  # a normal week: morning login, a few unlocks
    t = day0 + timedelta(days=d)
    logon(t, "alex", 2)
    for h in (2, 5, 8):
        logon(t + timedelta(hours=h, minutes=7 * d), "alex", 7)
fail(day0 + timedelta(days=2, hours=3), "alex", 7)  # one honest typo
logon(day0 + timedelta(days=2, hours=3, seconds=20), "alex", 7)
logon(day0 + timedelta(days=3, hours=1), "SYSTEM", 5)  # noise the parser drops
logon(day0 + timedelta(days=3, hours=1), "DESKTOP-SAMPLE$", 3)

night = datetime(2026, 1, 15, 0, 10)
attacker = "192.168.50.77"
for i, user in enumerate(["administrator", "guest", "backup", "admin"]):
    fail(night + timedelta(seconds=20 * i), user, 3, attacker, "0xc0000064" if user != "administrator" else "0xc000006a")
for i in range(7):
    fail(night + timedelta(minutes=3, seconds=25 * i), "alex", 3, attacker)
logon(night + timedelta(minutes=7), "alex", 10, attacker)
add(4720, night + timedelta(minutes=9), TargetUserName="support", TargetSid="S-1-5-21-1000-1000-1000-1005",
    SubjectUserName="alex")
add(4732, night + timedelta(minutes=9, seconds=30), MemberName="-", MemberSid="S-1-5-21-1000-1000-1000-1005",
    TargetUserName="Administrators", TargetSid="S-1-5-32-544", SubjectUserName="alex")
logon(night + timedelta(minutes=12), "support", 10, attacker)
add(1102, night + timedelta(minutes=15), SubjectUserName="alex")


def xml(eid, when, data):
    stamp = when.strftime("%Y-%m-%dT%H:%M:%S.0000000Z")
    if eid == 1102:
        body = ("<UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'>"
                f"<SubjectUserName>{data['SubjectUserName']}</SubjectUserName></LogFileCleared></UserData>")
    else:
        body = "<EventData>" + "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in data.items()) + "</EventData>"
    return (f"<Event xmlns='{NS}'><System><Provider Name='Microsoft-Windows-Security-Auditing'/>"
            f"<EventID>{eid}</EventID><TimeCreated SystemTime='{stamp}'/><Computer>DESKTOP-SAMPLE</Computer></System>{body}</Event>")


out = Path(__file__).resolve().parent.parent / "samples" / "sample-security-log.xml"
out.parent.mkdir(exist_ok=True)
out.write_text("\n".join(xml(*e) for e in sorted(events, key=lambda e: e[1])) + "\n", encoding="utf-8")
print(f"wrote {len(events)} events to {out}")
