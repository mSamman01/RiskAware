"""TCC 2-12-1-3: Monitor telework system events around the clock (24/7)."""
from datetime import datetime, timezone

from .base import FAIL, PARTIAL, PASS, Control
from ..wazuh import parse_timestamp

REQUIRED_DAEMONS = ["wazuh-analysisd", "wazuh-remoted", "wazuh-monitord", "wazuh-modulesd", "wazuh-db"]
STALE_AGENT_MINUTES = 10
MIN_HOURLY_COVERAGE = 0.9


class ContinuousMonitoring(Control):
    control_id = "2-12-1-3"
    title = "24/7 monitoring of telework systems"
    requirement = "Monitor telework system events around the clock to detect cybersecurity incidents."

    def run(self, client, settings):
        problems, evidence = [], []

        status = client.manager_status()
        down = [d for d in REQUIRED_DAEMONS if status.get(d) != "running"]
        for d in down:
            evidence.append({"item": "Manager service", "name": d, "state": status.get(d, "missing")})
        if down:
            problems.append(f"{len(down)} core Wazuh service(s) not running")

        now = datetime.now(timezone.utc)
        endpoints = [a for a in client.agents() if a["id"] != "000"]
        active = 0
        for a in endpoints:
            last = a.get("lastKeepAlive")
            age = (now - parse_timestamp(last)).total_seconds() / 60 if last else None
            if a.get("status") == "active" and age is not None and age <= STALE_AGENT_MINUTES:
                active += 1
            else:
                evidence.append({"item": "Agent", "name": f"{a['id']} {a['name']}",
                                 "state": a.get("status", "unknown") +
                                 (f", last seen {age:.0f} min ago" if age is not None else "")})
        if active < len(endpoints):
            problems.append(f"{len(endpoints) - active} of {len(endpoints)} agent(s) not reporting")

        hours = settings.lookback_hours
        counts = client.hourly_alert_counts(hours)
        covered = sum(1 for c in counts if c > 0)
        coverage = covered / hours if hours else 0
        if coverage < MIN_HOURLY_COVERAGE:
            problems.append(f"events received in only {covered} of the last {hours} hours")
            evidence.append({"item": "Event coverage", "name": f"last {hours} h",
                             "state": f"{covered}/{hours} hours with events"})

        summary_ok = (f"Wazuh manager healthy, {active}/{len(endpoints)} agents reporting, events received in "
                      f"{covered}/{hours} hours.")
        if not endpoints or active == 0 or down:
            return self.result(FAIL, "Monitoring is not running continuously: " + "; ".join(problems) + ".",
                               evidence, "Restore the Wazuh manager services and agents, and set up an alert "
                               "(e.g. email/Shuffle) for agents that disconnect.")
        if problems:
            return self.result(PARTIAL, "Monitoring has gaps: " + "; ".join(problems) + ".", evidence,
                               "Keep the Wazuh server running 24/7 (not on a laptop that sleeps), reconnect "
                               "the listed agents, and alert on agent disconnection.")
        return self.result(PASS, summary_ok, recommendation="Keep alerting on agent disconnection enabled.")
