import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import login_monitor as lm

UTC = timezone.utc
SAMPLE = Path(__file__).resolve().parent / "samples" / "sample-security-log.xml"
NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def event_xml(eid, stamp, **data):
    body = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in data.items())
    return (f"<Event xmlns='{NS}'><System><EventID>{eid}</EventID><TimeCreated SystemTime='{stamp}'/></System>"
            f"<EventData>{body}</EventData></Event>")


def fail(t, user="alex", ip="10.0.0.9"):
    return {"id": 4625, "time": t, "user": user, "ip": ip, "logon_type": 3, "reason": "Wrong password"}


def ok(t, user="alex", lt=2, ip=""):
    return {"id": 4624, "time": t, "user": user, "ip": ip, "logon_type": lt}


T0 = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)


class ParseTests(unittest.TestCase):
    def test_parse_time_handles_seven_digit_fraction(self):
        self.assertEqual(lm.parse_time("2026-01-15T12:00:05.1234567Z"),
                         datetime(2026, 1, 15, 12, 0, 5, 123456, tzinfo=UTC))

    def test_query_lists_every_event_and_window(self):
        q = lm.build_query(7)
        for eid in lm.EVENT_IDS:
            self.assertIn(f"EventID={eid}", q)
        self.assertIn("604800000", q)  # 7 days in milliseconds

    def test_parse_failed_login_with_reason(self):
        xml = event_xml(4625, "2026-01-15T12:00:00.0000000Z", TargetUserName="alex", LogonType="3",
                        IpAddress="10.0.0.9", Status="0xc000006d", SubStatus="0xC0000064")
        [e] = lm.parse_events(xml)
        self.assertEqual((e["user"], e["ip"], e["logon_type"], e["reason"]), ("alex", "10.0.0.9", 3, "Account does not exist"))

    def test_parse_drops_service_and_machine_logons(self):
        xml = "".join([
            event_xml(4624, "2026-01-15T12:00:00.0Z", TargetUserName="SYSTEM", LogonType="5"),
            event_xml(4624, "2026-01-15T12:00:01.0Z", TargetUserName="PC01$", LogonType="3"),
            event_xml(4624, "2026-01-15T12:00:02.0Z", TargetUserName="DWM-3", LogonType="2"),
            event_xml(4624, "2026-01-15T12:00:03.0Z", TargetUserName="alex", LogonType="2", IpAddress="-"),
        ])
        events = lm.parse_events(xml)
        self.assertEqual([(e["user"], e["ip"]) for e in events], [("alex", "")])

    def test_sample_file_parses_and_names_admin_member(self):
        events = lm.parse_events(SAMPLE.read_text(encoding="utf-8"))
        self.assertTrue(all(lm.is_human(e["user"]) for e in events if e["id"] in (4624, 4625)))
        added = next(e for e in events if e["id"] == 4732)
        self.assertEqual(added["user"], "support")  # SID resolved from the 4720 event
        self.assertEqual(events, sorted(events, key=lambda e: e["time"]))


class RuleTests(unittest.TestCase):
    def rules(self, events):
        return [a["rule"] for a in lm.detect(events, tz=UTC)]

    def test_brute_force_needs_five_close_failures(self):
        four = [fail(T0 + timedelta(minutes=i)) for i in range(4)]
        self.assertNotIn("brute_force", self.rules(four))
        five = four + [fail(T0 + timedelta(minutes=4))]
        self.assertEqual(self.rules(five).count("brute_force"), 1)

    def test_slow_failures_are_not_brute_force(self):
        spread = [fail(T0 + timedelta(minutes=10 * i)) for i in range(6)]
        self.assertNotIn("brute_force", self.rules(spread))

    def test_spraying_many_accounts_one_source(self):
        events = [fail(T0 + timedelta(seconds=10 * i), user=u) for i, u in enumerate(["a", "b", "c"])]
        alerts = lm.detect(events, tz=UTC)
        self.assertEqual([a["rule"] for a in alerts], ["spraying"])
        self.assertEqual(alerts[0]["ip"], "10.0.0.9")

    def test_no_spraying_without_source_ip(self):
        events = [fail(T0 + timedelta(seconds=10 * i), user=u, ip="") for i, u in enumerate(["a", "b", "c"])]
        self.assertNotIn("spraying", self.rules(events))

    def test_success_after_failures_alerts_once(self):
        events = [fail(T0 + timedelta(minutes=i)) for i in range(3)]
        events += [ok(T0 + timedelta(minutes=4)), ok(T0 + timedelta(minutes=5), lt=7)]
        self.assertEqual(self.rules(events).count("success_after_failures"), 1)

    def test_one_typo_then_login_is_quiet(self):
        self.assertEqual(self.rules([fail(T0), ok(T0 + timedelta(seconds=20))]), [])

    def test_off_hours_uses_local_time(self):
        late = ok(datetime(2026, 1, 15, 2, 30, tzinfo=UTC))
        self.assertEqual(self.rules([late]), ["off_hours"])
        self.assertEqual(lm.detect([late], tz=timezone(timedelta(hours=8))), [])  # 10:30 there

    def test_rdp_and_account_events(self):
        events = [ok(T0, lt=10, ip="10.0.0.5"),
                  {"id": 4720, "time": T0, "user": "support", "by": "alex", "sid": ""},
                  {"id": 4732, "time": T0, "user": "support", "group": "Administrators", "group_sid": lm.ADMINS_SID, "by": "alex"},
                  {"id": 4732, "time": T0, "user": "support", "group": "Users", "group_sid": "S-1-5-32-545", "by": "alex"},
                  {"id": 1102, "time": T0, "user": "alex", "by": "alex"}]
        self.assertEqual(sorted(self.rules(events)), ["account_created", "admin_added", "log_cleared", "rdp_logon"])

    def test_sample_story_raises_every_rule(self):
        events = lm.parse_events(SAMPLE.read_text(encoding="utf-8"))
        rules = set(self.rules(events))
        self.assertEqual(rules, set(lm.RULES))
        alerts = lm.detect(events, tz=UTC)
        self.assertEqual([a["severity"] for a in alerts], sorted((a["severity"] for a in alerts), key=["HIGH", "MEDIUM"].index))


class DashboardTests(unittest.TestCase):
    def test_log_text_cannot_break_out_of_script(self):
        report = {"events": [{"user": "</script><script>alert(1)</script>"}]}
        page = lm.render_dashboard(report, "<script>const D = /*DATA*/null;</script>")
        self.assertEqual(page.count("</script>"), 1)
        self.assertIn("<\\/script>", page)

    def test_template_has_placeholder(self):
        self.assertIn("/*DATA*/null", (Path(lm.HERE) / "dashboard.html").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
