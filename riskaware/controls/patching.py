"""TCC 2-3-1-1: Apply updates and security patches at least once every three months.

Uses Wazuh Vulnerability Detection. A Critical or High CVE that was published
more than PATCH_MAX_AGE_DAYS ago and is still open means a patch cycle was missed.
"""
from collections import defaultdict
from datetime import datetime, timezone

from .base import FAIL, MANUAL, PARTIAL, PASS, Control
from ..wazuh import parse_timestamp

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Unscored"]


def overdue(vuln, now, max_age_days):
    published = vuln.get("vulnerability", {}).get("published_at")
    if not published:
        return False
    return (now - parse_timestamp(published)).days > max_age_days


class Patching(Control):
    control_id = "2-3-1-1"
    title = "Security updates and patching"
    requirement = "Apply updates and security patches for telework systems at least once every three months."

    def run(self, client, settings):
        vulns = client.vulnerabilities()
        if vulns is None:
            return self.result(
                MANUAL,
                "Wazuh Vulnerability Detection is not enabled, so patch status could not be checked.",
                recommendation="Enable <vulnerability-detection> in the manager's ossec.conf, or provide patch "
                               "reports (e.g. WSUS/Intune) as manual evidence.",
                automated=False)

        now = datetime.now(timezone.utc)
        max_age = settings.patch_max_age_days
        counts = {s: 0 for s in SEVERITY_ORDER}
        late_serious = late_other = 0
        groups = defaultdict(lambda: {"cves": 0, "overdue": 0, "worst": "Unscored", "oldest": None})

        for v in vulns:
            info = v.get("vulnerability", {})
            sev = (info.get("severity") or "").title()
            sev = sev if sev in counts else "Unscored"  # Wazuh writes "-" when NVD has no CVSS score yet
            counts[sev] += 1
            is_late = overdue(v, now, max_age)
            if is_late and sev in ("Critical", "High"):
                late_serious += 1
            elif is_late:
                late_other += 1
            pkg = v.get("package", {})
            g = groups[(v.get("agent", {}).get("name", "-"), pkg.get("name", "-"), pkg.get("version", "-"))]
            g["cves"] += 1
            g["overdue"] += is_late
            if SEVERITY_ORDER.index(sev) < SEVERITY_ORDER.index(g["worst"]):
                g["worst"] = sev
            pub = info.get("published_at")
            if pub and (g["oldest"] is None or pub < g["oldest"]):
                g["oldest"] = pub

        rows = [{"agent": a, "package": p, "version": ver, "worst_severity": g["worst"], "cves": g["cves"],
                 "overdue": g["overdue"], "oldest_cve": (g["oldest"] or "-")[:10]}
                for (a, p, ver), g in groups.items()]
        rows.sort(key=lambda r: (SEVERITY_ORDER.index(r["worst_severity"]), -r["overdue"], -r["cves"]))

        breakdown = ", ".join(f"{counts[s]} {s.lower()}" for s in SEVERITY_ORDER)
        summary = f"{len(vulns)} open CVE(s) ({breakdown})"
        rec = (f"Patch the packages listed first (Critical/High), then set up a patch cycle of at most {max_age} "
               "days (Windows Update for Business / WSUS, unattended-upgrades on Linux).")
        if late_serious:
            return self.result(FAIL, f"{summary}; {late_serious} Critical/High CVE(s) have been public for more "
                               f"than {max_age} days without a patch.", rows[:20], rec)
        if late_other:
            return self.result(PARTIAL, f"{summary}; no overdue Critical/High CVEs, but {late_other} lower-"
                               f"severity CVE(s) are older than {max_age} days.", rows[:20], rec)
        return self.result(PASS, f"{summary}; nothing is older than the {max_age}-day patch window.", rows[:20],
                           "Keep the patch cycle within three months.")
