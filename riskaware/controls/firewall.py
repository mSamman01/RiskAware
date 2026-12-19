"""TCC 2-4-1-2: Review firewall rules and configuration at least once a year.

Uses the firewall checks from Wazuh SCA (CIS benchmarks): Windows Defender
Firewall profiles on Windows, ufw on Ubuntu.
"""
from .sca_checks import ScaKeywordControl


class FirewallReview(ScaKeywordControl):
    control_id = "2-4-1-2"
    title = "Firewall rules and configuration review"
    requirement = "Review firewall rules and configurations at least once every year."
    keywords = ("firewall", "ufw")
    topic = "firewall checks"
    fix_hint = ("Turn the host firewall on for every profile with inbound connections blocked by default "
                "(Windows Defender Firewall via Group Policy; 'ufw default deny incoming' and 'ufw enable' on "
                "Linux), enable firewall logging, and document a yearly rule review.")
