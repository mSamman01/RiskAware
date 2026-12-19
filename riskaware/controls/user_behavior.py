"""TCC 2-11-1-2: Monitor and analyse user behaviour (UBA)."""
from zoneinfo import ZoneInfo

from .base import FAIL, PARTIAL, PASS, Control, get_logins

# Each finding type: (label, which Wazuh alerts to look for)
BEHAVIOUR_RULES = [
    ("Repeated login failures / brute force", {"groups": ["authentication_failures"]}),
    ("Login attempt with non-existent user", {"rule_ids": [5710]}),
    ("User account created or changed", {"groups": ["adduser", "account_changed"]}),
    ("Privilege escalation (sudo to root)", {"rule_ids": [5402, 5403]}),
]


def group_findings(rows):
    """Merge identical findings (same type, user, source, host) into one row with a count."""
    grouped = {}
    for r in rows:
        key = (r["finding"], r["user"], r["source"], r["host"])
        if key not in grouped:
            grouped[key] = {"finding": r["finding"], "user": r["user"], "source": r["source"],
                            "host": r["host"], "count": 0, "first_seen": r["time"], "last_seen": r["time"]}
        g = grouped[key]
        g["count"] += 1
        g["first_seen"] = min(g["first_seen"], r["time"])
        g["last_seen"] = max(g["last_seen"], r["time"])
    return list(grouped.values())


def off_hours_logins(logins, start_hour, end_hour, tz_name):
    tz = ZoneInfo(tz_name)
    out = []
    for login in logins:
        local = login["time"].astimezone(tz)
        if not (start_hour <= local.hour < end_hour):
            out.append({**login, "local_time": local.strftime("%Y-%m-%d %H:%M")})
    return out


class UserBehavior(Control):
    control_id = "2-11-1-2"
    title = "Monitoring and analysing user behaviour"
    requirement = "Monitor and analyse telework user behaviour to detect unusual activity."

    def run(self, client, settings):
        hours = settings.lookback_hours
        logins = get_logins(client, hours)
        auth_alerts = client.alerts(hours, groups=["authentication_success", "authentication_failed",
                                                   "authentication_failures"])
        if not auth_alerts:
            return self.result(
                FAIL,
                f"No authentication activity was collected in the last {hours} h, so user behaviour is "
                "not being monitored.",
                recommendation="Install the Wazuh agent on every telework endpoint and forward Windows "
                               "Security / Linux auth logs.")

        evidence = []
        for label, query in BEHAVIOUR_RULES:
            for a in client.alerts(hours, **query):
                d = a.get("data", {})
                # for sudo the interesting user is who ran it (srcuser); otherwise the target account
                order = ("srcuser", "dstuser") if "sudo" in a["rule"].get("groups", []) else ("dstuser", "srcuser")
                user = (d.get(order[0]) or d.get(order[1])
                        or d.get("win", {}).get("eventdata", {}).get("targetUserName") or "-")
                evidence.append({"finding": label, "user": user, "source": d.get("srcip", "-"),
                                 "host": a.get("agent", {}).get("name", "-"),
                                 "time": a["timestamp"][:16].replace("T", " ") + " UTC"})

        for login in off_hours_logins(logins, settings.business_hours_start,
                                      settings.business_hours_end, settings.timezone):
            evidence.append({"finding": "Login outside business hours", "user": login["user"],
                             "source": login["source"], "host": login["host"],
                             "time": login["local_time"] + f" ({settings.timezone})"})

        events = len(evidence)
        evidence = group_findings(evidence)
        if not evidence:
            return self.result(
                PASS,
                f"User behaviour is monitored ({len(auth_alerts)} authentication events in {hours} h) and "
                "no unusual activity was found.",
                recommendation="Keep reviewing UBA findings daily.")

        counts = {}
        for e in evidence:
            counts[e["finding"]] = counts.get(e["finding"], 0) + e["count"]
        breakdown = ", ".join(f"{n} {k.lower()}" for k, n in counts.items())
        return self.result(
            PARTIAL,
            f"User behaviour is monitored ({len(auth_alerts)} authentication events in {hours} h), but "
            f"{events} unusual event(s) need review: {breakdown}.",
            evidence[:30],
            "Review each finding with the user's manager, lock accounts showing brute-force activity, and "
            "confirm that new accounts and privilege changes were approved.")
