"""TCC 2-4-1-3: Protection against DDoS attacks.

Endpoint logs cannot prove that DDoS protection exists - that lives at the ISP,
firewall or WAF. So this control is always MANUAL (not scored), but we attach
any flood-related alerts Wazuh saw as supporting evidence.
"""
from collections import Counter

from .base import MANUAL, Control


class DDoSProtection(Control):
    control_id = "2-4-1-3"
    title = "Protection against DDoS attacks"
    requirement = "Protect telework systems against Distributed Denial of Service attacks."

    def run(self, client, settings):
        alerts = client.alerts(settings.lookback_hours, rule_ids=settings.ddos_rule_ids,
                               description_contains="flood")
        by_source = Counter(
            (a.get("data", {}).get("srcip", "unknown"), a["rule"]["description"]) for a in alerts)
        evidence = [{"source_ip": ip, "alert": desc, "count": n} for (ip, desc), n in by_source.most_common(15)]

        seen = (f"Wazuh recorded {len(alerts)} flood-related alert(s) in the last {settings.lookback_hours} h "
                f"from {len({e['source_ip'] for e in evidence})} source(s)." if alerts
                else f"Wazuh recorded no flood-related alerts in the last {settings.lookback_hours} h.")
        return self.result(
            MANUAL,
            seen + " DDoS protection itself must be shown with network-side evidence.",
            evidence,
            "Collect: the ISP/cloud DDoS protection contract or service config, firewall/WAF rate-limiting "
            "rules for the remote-access gateway (VPN/RDP), and the DDoS response procedure.",
            automated=False)
