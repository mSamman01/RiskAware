"""Shared building blocks for every control check."""
from dataclasses import asdict, dataclass, field

from ..wazuh import parse_timestamp

PASS = "PASS"          # evidence shows the control is met
PARTIAL = "PARTIAL"    # control partly met, or findings need review
FAIL = "FAIL"          # evidence shows the control is not met
MANUAL = "MANUAL"      # cannot be decided from Wazuh data alone; auditor evidence needed
ERROR = "ERROR"        # the check itself could not run

SCORE = {PASS: 1.0, PARTIAL: 0.5, FAIL: 0.0}


@dataclass
class ControlResult:
    control_id: str
    title: str
    status: str
    summary: str
    evidence: list = field(default_factory=list)   # list of flat dicts, shown as a table
    recommendation: str = ""
    automated: bool = True                          # False = not counted in the score

    def to_dict(self):
        return asdict(self)


class Control:
    control_id = ""
    title = ""
    requirement = ""   # the NCA TCC wording, in short

    def run(self, client, settings) -> ControlResult:
        raise NotImplementedError

    def result(self, status, summary, evidence=None, recommendation="", automated=True):
        return ControlResult(self.control_id, self.title, status, summary,
                             evidence or [], recommendation, automated)

    @staticmethod
    def endpoints(client):
        """(active agents, agents not reporting), excluding the Wazuh manager itself (000)."""
        agents = [a for a in client.agents() if a["id"] != "000"]
        return ([a for a in agents if a.get("status") == "active"],
                [a for a in agents if a.get("status") != "active"])

    @staticmethod
    def not_assessed(result, missing):
        """A control can't PASS for endpoints it could not see: cap at PARTIAL and say which."""
        if missing:
            names = ", ".join(f"{a['name']} ({a.get('status', 'unknown')})" for a in missing)
            result.summary += f" Not assessed: {names}."
            if result.status == PASS:
                result.status = PARTIAL
        return result


# ---------- login events (used by 2-2-1-2 and 2-11-1-2) ----------

# Built-in Windows accounts that log on constantly and are not people
SERVICE_ACCOUNTS = {"system", "local service", "network service", "anonymous logon"}
# 2 = keyboard at the machine, 10 = RDP, 11 = cached credentials
INTERACTIVE_LOGON_TYPES = {"2", "10", "11"}
LOCAL_ADDRESSES = {"", "-", "127.0.0.1", "::1"}


def extract_login(alert):
    """Turn a Wazuh 'authentication_success' alert into
    {user, source, host, time}, or None if it is not a human login.

    Windows: event 4624 with an interactive/RDP logon type.
    Linux:   any login that carries a source IP (sshd); PAM session lines are
             skipped because they duplicate the sshd login without an IP.
    """
    data = alert.get("data", {})
    host = alert.get("agent", {}).get("name", "unknown")
    time = parse_timestamp(alert["timestamp"])

    win = data.get("win")
    if win:
        if str(win.get("system", {}).get("eventID")) != "4624":
            return None
        ev = win.get("eventdata", {})
        if str(ev.get("logonType")) not in INTERACTIVE_LOGON_TYPES:
            return None
        user = (ev.get("targetUserName") or "").strip()
        if not user or user.endswith("$") or user.lower() in SERVICE_ACCOUNTS \
                or user.upper().startswith(("DWM-", "UMFD-")):
            return None
        ip = (ev.get("ipAddress") or "").strip()
        source = f"console@{host}" if ip in LOCAL_ADDRESSES else ip
        return {"user": user.lower(), "source": source, "host": host, "time": time}

    if alert.get("decoder", {}).get("name") == "pam":
        return None
    user = data.get("dstuser") or data.get("srcuser")
    ip = data.get("srcip")
    if not user or not ip:
        return None
    return {"user": user.lower(), "source": ip, "host": host, "time": time}


def get_logins(client, hours):
    alerts = client.alerts(hours, groups=["authentication_success"])
    return [login for login in map(extract_login, alerts) if login]
