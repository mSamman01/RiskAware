"""TCC 2-3-1-4: Secure session management (authenticity, lockout and timeout).

Uses the SCA (CIS) checks about idle/inactivity timeouts, screen locking and
remote-session limits. Account lockout after failed passwords is covered by
2-2-1-3, so it is excluded here.
"""
from .sca_checks import ScaKeywordControl


class SessionManagement(ScaKeywordControl):
    control_id = "2-3-1-4"
    title = "Secure session management"
    requirement = "Secure session management, including session authenticity, lockout and timeout."
    # Phrases tuned against real CIS Windows 11 and Ubuntu 24.04 benchmark titles.
    keywords = ("inactivity limit", "idle", "time limit for", "screen saver", "screensaver", "screen lock",
                "shell timeout", "tmout", "clientalive", "maxsessions", "logingracetime", "authentication timeout",
                "smart card removal", "session key", "session security", "null session")
    # Lock-screen *features* (camera, Cortana, notifications) are not about session locking.
    exclude = ("account lockout", "password", "lock screen")
    topic = "session lock/timeout checks"
    fix_hint = ("Set an idle lock (e.g. 'Interactive logon: Machine inactivity limit' = 900 s on Windows), "
                "RDP session time limits, and on Linux SSH ClientAliveInterval/ClientAliveCountMax and a shell "
                "TMOUT; then re-run the assessment.")
