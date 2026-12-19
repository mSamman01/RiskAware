"""TCC 2-2-1-3: Secure identity and password management.

Uses the password and account-lockout checks from Wazuh SCA (CIS benchmarks).
"""
from .sca_checks import ScaKeywordControl

KEYWORDS = ("password", "passwd", "pwquality", "lockout", "faillock", "pwhistory", "credential")


def is_password_check(check):
    title = (check.get("title") or "").lower()
    return any(k in title for k in KEYWORDS)


class PasswordPolicy(ScaKeywordControl):
    control_id = "2-2-1-3"
    title = "Secure identity and password management"
    requirement = "Use secure standards (length, complexity, lockout, history) for telework identities and passwords."
    keywords = KEYWORDS
    topic = "password/lockout checks"
    fix_hint = ("Apply the 'fix' for each failed check, ideally through Group Policy (Windows) or "
                "pam_pwquality / pam_faillock (Linux), then re-run the assessment.")
