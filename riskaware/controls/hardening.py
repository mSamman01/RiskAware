"""TCC 2-3-1-2: Review telework system configuration and hardening at least once a year.

Uses each agent's SCA (CIS benchmark) policy summary: when it was last scanned
and its overall score.
"""
from datetime import datetime, timezone

from .base import FAIL, MANUAL, PARTIAL, PASS, Control
from ..wazuh import parse_timestamp

MAX_SCAN_AGE_DAYS = 365


class Hardening(Control):
    control_id = "2-3-1-2"
    title = "Configuration review and hardening"
    requirement = "Review telework systems' configurations and hardening at least once every year."

    def run(self, client, settings):
        active, missing = self.endpoints(client)
        return self.not_assessed(self._run(client, settings, active), missing)

    def _run(self, client, settings, active):
        now = datetime.now(timezone.utc)
        evidence, stale, weak, agents = [], 0, 0, 0
        for agent in active:
            agents += 1
            policies = client.sca_policies(agent["id"])
            if not policies:
                stale += 1
                evidence.append({"agent": agent["name"], "benchmark": "-", "score": "-", "passed": "-",
                                 "failed": "-", "last_scan": "never"})
                continue
            for p in policies:
                end = p.get("end_scan")
                age = (now - parse_timestamp(end)).days if end else None
                score = p.get("score")
                if age is None or age > MAX_SCAN_AGE_DAYS:
                    stale += 1
                elif score is not None and score < settings.hardening_min_score:
                    weak += 1
                evidence.append({"agent": agent["name"], "benchmark": p.get("name", p.get("policy_id")),
                                 "score": f"{score}%" if score is not None else "-",
                                 "passed": p.get("pass"), "failed": p.get("fail"),
                                 "last_scan": f"{age} day(s) ago" if age is not None else "never"})

        if agents == 0:
            return self.result(MANUAL, "No active agents to assess.", automated=False)
        rec = (f"Work through the failed CIS checks of each benchmark until every agent scores at least "
               f"{settings.hardening_min_score}%, and keep SCA scans running so the review happens continuously.")
        if stale:
            return self.result(FAIL, f"{stale} benchmark(s) have not been scanned in the last {MAX_SCAN_AGE_DAYS} "
                               "days, so the yearly hardening review is not evidenced.", evidence, rec)
        if weak:
            return self.result(PARTIAL, f"Configurations are reviewed (CIS scans are current), but {weak} "
                               f"benchmark(s) score below {settings.hardening_min_score}%.", evidence, rec)
        return self.result(PASS, f"All {len(evidence)} benchmark(s) were scanned within the last year and score at "
                           f"least {settings.hardening_min_score}%.", evidence,
                           "Keep SCA enabled and re-check after configuration changes.")
