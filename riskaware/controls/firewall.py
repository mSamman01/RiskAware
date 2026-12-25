"""TCC 2-4-1-2: Review firewall rules and configuration at least once a year.

Uses the firewall checks from Wazuh SCA (CIS benchmarks): Windows Defender
Firewall profiles on Windows, ufw on Ubuntu.
"""
from .sca_checks import ScaKeywordControl


def family(title):
    t = title.lower()
    if "nftables" in t:
        return "nftables"
    if "iptables" in t:
        return "iptables"
    if "ufw" in t:
        return "ufw"
    return None


class FirewallReview(ScaKeywordControl):
    control_id = "2-4-1-2"
    title = "Firewall rules and configuration review"
    requirement = "Review firewall rules and configurations at least once every year."
    keywords = ("firewall", "ufw", "nftables", "iptables")
    topic = "firewall checks"
    fix_hint = ("Turn the host firewall on for every profile with inbound connections blocked by default "
                "(Windows Defender Firewall via Group Policy; 'ufw default deny incoming' and 'ufw enable' on "
                "Linux), enable firewall logging, and document a yearly rule review.")

    def select(self, checks):
        """CIS Linux benchmarks offer ufw, nftables and iptables as alternatives (use exactly one), so a host
        always fails the sections for the tools it does not use. Keep the best-scoring tool's checks plus
        the general ones."""
        groups = {}
        for c in checks:
            groups.setdefault(family(c.get("title") or ""), []).append(c)
        tools = {k: v for k, v in groups.items() if k}
        if len(tools) <= 1:
            return checks

        def pass_rate(cs):
            return sum(c.get("result") == "passed" for c in cs) / len(cs)
        best = max(tools, key=lambda k: pass_rate(tools[k]))
        return groups.get(None, []) + tools[best]
