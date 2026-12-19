"""TCC 2-2-1-2: Restrict concurrent remote access for the same user."""
from collections import defaultdict
from datetime import timedelta

from .base import FAIL, PARTIAL, PASS, Control, get_logins


def find_concurrent_logins(logins, window_minutes):
    """Same user logging in from two different sources within the window.

    Returns one finding per (user, pair of sources), keeping the first time it
    was seen.
    """
    window = timedelta(minutes=window_minutes)
    by_user = defaultdict(list)
    for login in sorted(logins, key=lambda x: x["time"]):
        by_user[login["user"]].append(login)

    findings, seen = [], set()
    for user, events in by_user.items():
        for i, first in enumerate(events):
            for second in events[i + 1:]:
                if second["time"] - first["time"] > window:
                    break
                key = (user, frozenset((first["source"], second["source"])))
                if first["source"] != second["source"] and key not in seen:
                    seen.add(key)
                    findings.append({
                        "user": user,
                        "first_source": first["source"],
                        "first_login": first["time"].strftime("%Y-%m-%d %H:%M UTC"),
                        "second_source": second["source"],
                        "second_login": second["time"].strftime("%Y-%m-%d %H:%M UTC"),
                        "host": second["host"],
                    })
    return findings


class ConcurrentLogins(Control):
    control_id = "2-2-1-2"
    title = "Restricting concurrent logins"
    requirement = "Restrict remote access for the same user from multiple computers at the same time."

    def run(self, client, settings):
        logins = get_logins(client, settings.lookback_hours)
        recommendation = (
            "Enforce a single session per user: on Windows set the GPO 'Restrict Remote Desktop "
            "Services users to a single Remote Desktop Services session'; on Linux add "
            "'* hard maxlogins 1' to /etc/security/limits.conf (or limit sessions in the VPN/remote "
            "access gateway). Investigate each listed user for possible credential sharing or compromise."
        )
        if not logins:
            return self.result(
                PARTIAL,
                f"No user logins were recorded in the last {settings.lookback_hours} h, so concurrent "
                "access could not be tested. Confirm that login events are being collected.",
                recommendation=recommendation)

        findings = find_concurrent_logins(logins, settings.concurrent_window_minutes)
        users = len({x["user"] for x in logins})
        if findings:
            return self.result(
                FAIL,
                f"{len(findings)} case(s) of the same user logged in from different sources within "
                f"{settings.concurrent_window_minutes} min ({len(logins)} logins by {users} users analysed).",
                findings, recommendation)
        return self.result(
            PASS,
            f"No concurrent logins found: {len(logins)} logins by {users} users analysed over the last "
            f"{settings.lookback_hours} h.",
            recommendation="Keep the single-session restriction in place and keep collecting login events.")
