"""Shared logic for controls judged from Wazuh SCA (CIS benchmark) checks.

A subclass lists title keywords; every SCA check whose title contains one of
them counts towards the control.
"""
from .base import FAIL, MANUAL, PARTIAL, PASS, Control


class ScaKeywordControl(Control):
    keywords = ()
    exclude = ()           # title words that disqualify a check
    topic = "checks"       # used in the summary, e.g. "password/lockout checks"
    fix_hint = ""

    def matches(self, check):
        # Title only: many unrelated CIS checks mention these words in their long description.
        title = (check.get("title") or "").lower()
        return any(k in title for k in self.keywords) and not any(x in title for x in self.exclude)

    def select(self, checks):
        """Hook for subclasses to narrow one agent's matching checks further."""
        return checks

    def run(self, client, settings):
        active, missing = self.endpoints(client)
        return self.not_assessed(self._evaluate(client, active), missing)

    def _evaluate(self, client, agents):
        passed = failed = 0
        failures, agents_with_data = [], 0
        for agent in agents:
            checks = self.select([c for c in client.sca_checks(agent["id"]) if self.matches(c)])
            agents_with_data += bool(checks)
            for c in checks:
                if c.get("result") == "passed":
                    passed += 1
                elif c.get("result") == "failed":
                    failed += 1
                    failures.append({"agent": agent["name"], "check_id": c.get("id"), "check": c.get("title"),
                                     "fix": (c.get("remediation") or "")[:160]})

        if passed + failed == 0:
            return self.result(
                MANUAL,
                f"No {self.topic} were found in the SCA results. Make sure the SCA module is enabled on the "
                "agents, or provide the configuration as manual evidence.",
                automated=False)

        rate = passed / (passed + failed)
        status = PASS if failed == 0 else PARTIAL if rate >= 0.8 else FAIL
        return self.result(
            status,
            f"{passed} of {passed + failed} {self.topic} passed ({rate:.0%}) across {agents_with_data} agent(s).",
            failures,
            self.fix_hint if failures else "Configuration meets the CIS checks. Re-assess after any change.")
