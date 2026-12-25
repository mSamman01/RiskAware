"""Run with:  python -m pytest"""
from datetime import datetime, timedelta, timezone

import pytest

from riskaware.assessment import compliance_score, run_assessment
from riskaware.config import Settings
from riskaware.controls.base import extract_login
from riskaware.controls.concurrent_logins import find_concurrent_logins
from riskaware.controls.password_policy import is_password_check
from riskaware.report import build_pdf
from riskaware.wazuh import DemoClient

T0 = datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)


def login(user, source, minutes):
    return {"user": user, "source": source, "host": "h", "time": T0 + timedelta(minutes=minutes)}


def test_concurrent_detected_within_window():
    found = find_concurrent_logins([login("ali", "10.0.0.1", 0), login("ali", "10.0.0.2", 30)], 60)
    assert len(found) == 1 and found[0]["user"] == "ali"


def test_concurrent_ignores_same_source_and_outside_window():
    logins = [login("ali", "10.0.0.1", 0), login("ali", "10.0.0.1", 5), login("ali", "10.0.0.2", 120)]
    assert find_concurrent_logins(logins, 60) == []


def test_extract_login_filters_service_and_network_logons():
    def win(user, ltype, ip="-"):
        return {"timestamp": "2026-01-01T09:00:00.000+0000", "agent": {"name": "pc"},
                "data": {"win": {"system": {"eventID": "4624"},
                                 "eventdata": {"targetUserName": user, "logonType": ltype, "ipAddress": ip}}}}
    assert extract_login(win("SYSTEM", "5")) is None
    assert extract_login(win("bob", "3", "10.0.0.5")) is None          # network logon, not interactive
    assert extract_login(win("PC01$", "2")) is None                     # computer account
    assert extract_login(win("bob", "10", "10.0.0.5"))["source"] == "10.0.0.5"
    assert extract_login(win("bob", "2", "127.0.0.1"))["source"] == "console@pc"


def test_pam_lines_are_not_counted_as_logins():
    pam = {"timestamp": "2026-01-01T09:00:00.000+0000", "agent": {"name": "srv"},
           "decoder": {"name": "pam"}, "data": {"dstuser": "bob"}}
    assert extract_login(pam) is None


def test_password_check_keywords():
    assert is_password_check({"title": "Ensure 'Minimum password length' is set to '14'"})
    assert not is_password_check({"title": "Ensure 'Turn off Autoplay' is set to 'Enabled'"})


def test_score_ignores_manual_and_error():
    results = [{"status": "PASS", "automated": True}, {"status": "FAIL", "automated": True},
               {"status": "MANUAL", "automated": False}, {"status": "ERROR", "automated": True}]
    assert compliance_score(results) == 50.0


@pytest.fixture
def demo_assessment():
    return run_assessment(DemoClient(), Settings(demo_mode=True))


def test_demo_assessment_end_to_end(demo_assessment):
    by_id = {r["control_id"]: r for r in demo_assessment["results"]}
    assert set(by_id) == {"2-1-1-1", "2-2-1-2", "2-2-1-3", "2-3-1-1", "2-3-1-2", "2-3-1-4", "2-4-1-1",
                          "2-4-1-2", "2-4-1-3", "2-11-1-2", "2-12-1-3"}
    assert not any(r["status"] == "ERROR" for r in by_id.values())
    assert by_id["2-2-1-2"]["status"] == "FAIL"                       # fahad + analyst
    assert {e["user"] for e in by_id["2-2-1-2"]["evidence"]} == {"fahad", "analyst"}
    assert by_id["2-4-1-3"]["automated"] is False
    assert by_id["2-12-1-3"]["status"] == "PARTIAL"                   # disconnected agent + 3h gap


def test_pdf_builds(demo_assessment):
    assert build_pdf(demo_assessment).startswith(b"%PDF")


def test_identical_behaviour_findings_are_grouped():
    from riskaware.controls.user_behavior import group_findings
    rows = [{"finding": "Bad user", "user": "x", "source": "1.1.1.1", "host": "h", "time": t}
            for t in ("2026-01-01 10:00", "2026-01-01 09:00", "2026-01-01 11:00")]
    rows.append({"finding": "Bad user", "user": "y", "source": "1.1.1.1", "host": "h", "time": "2026-01-01 10:00"})
    out = group_findings(rows)
    assert len(out) == 2
    x = next(r for r in out if r["user"] == "x")
    assert (x["count"], x["first_seen"], x["last_seen"]) == (3, "2026-01-01 09:00", "2026-01-01 11:00")


def test_exposed_ports_skip_loopback_udp_and_closed():
    from riskaware.controls.network_ports import exposed_ports
    ports = [
        {"local": {"ip": "0.0.0.0", "port": 445}, "protocol": "tcp", "state": "listening", "process": "System"},
        {"local": {"ip": "127.0.0.1", "port": 5432}, "protocol": "tcp", "state": "listening"},
        {"local": {"ip": "::", "port": 3389}, "protocol": "tcp6", "state": "listening"},
        {"local": {"ip": "0.0.0.0", "port": 137}, "protocol": "udp", "state": ""},
        {"local": {"ip": "0.0.0.0", "port": 80}, "protocol": "tcp", "state": "established"},
    ]
    assert set(exposed_ports(ports)) == {445, 3389}


def test_patching_flags_only_old_serious_cves():
    from riskaware.controls.patching import overdue
    now = datetime(2026, 6, 1, tzinfo=timezone.utc)
    old = {"vulnerability": {"published_at": "2026-01-01T00:00:00Z"}}
    new = {"vulnerability": {"published_at": "2026-05-20T00:00:00Z"}}
    assert overdue(old, now, 90) and not overdue(new, now, 90)


def test_session_checks_exclude_password_and_account_lockout():
    from riskaware.controls.session_management import SessionManagement
    c = SessionManagement()
    assert c.matches({"title": "Ensure 'Interactive logon: Machine inactivity limit' is set to '900'"})
    assert not c.matches({"title": "Ensure 'Account lockout duration' is set to '15 or more minute(s)'"})
    assert not c.matches({"title": "Ensure 'Minimum password length' is set to '14'"})


def test_patching_is_manual_when_detector_disabled():
    from riskaware.controls.patching import Patching

    class NoVulns(DemoClient):
        def vulnerabilities(self):
            return None
    result = Patching().run(NoVulns(), Settings(demo_mode=True))
    assert result.status == "MANUAL" and result.automated is False


def test_session_keywords_on_real_cis_titles():
    from riskaware.controls.session_management import SessionManagement
    c = SessionManagement()
    yes = ["Ensure 'Set time limit for disconnected sessions' is set to 'Enabled: 1 minute'.",
           "Ensure sshd MaxSessions is configured.", "Ensure GDM screen locks cannot be overridden.",
           "Ensure 'Microsoft network server: Amount of idle time required before suspending session' is set to '15'."]
    no = ["Ensure 'Allow Cortana above lock screen' is set to 'Disabled'.",
          "Ensure 'Prevent enabling lock screen camera' is set to 'Enabled'.",
          "Ensure session initiation information is collected.",
          "Ensure 'Remote Desktop Configuration (SessionEnv)' is set to 'Disabled'."]
    assert all(c.matches({"title": t}) for t in yes)
    assert not any(c.matches({"title": t}) for t in no)


def test_unscored_cves_are_not_counted_as_low():
    from riskaware.controls.patching import Patching

    class Unscored(DemoClient):
        def vulnerabilities(self):
            return [{"agent": {"name": "a"}, "package": {"name": "p", "version": "1"},
                     "vulnerability": {"id": "CVE-1", "severity": "-", "published_at": "2020-01-01T00:00:00Z"}}]
    r = Patching().run(Unscored(), Settings(demo_mode=True))
    assert "1 unscored" in r.summary and "0 low" in r.summary


def test_firewall_control_uses_firewall_checks_only():
    from riskaware.controls.firewall import FirewallReview
    c = FirewallReview()
    assert c.matches({"title": "Ensure 'Windows Firewall: Public: Inbound connections' is set to 'Block (default)'."})
    assert c.matches({"title": "Ensure ufw default deny firewall policy."})
    assert not c.matches({"title": "Ensure 'Minimum password length' is set to '14'."})


def test_timed_out_request_is_retried_once():
    import requests
    from riskaware.wazuh import _with_retry
    calls = []

    def flaky():
        calls.append(1)
        if len(calls) == 1:
            raise requests.exceptions.ReadTimeout()
        return "ok"
    assert _with_retry(flaky) == "ok" and len(calls) == 2


class _FakeResponse:
    def __init__(self, status, payload=None, text=""):
        self.status_code, self._payload, self.text = status, payload, text

    def json(self):
        return self._payload


def _live_client(monkeypatch, responses):
    """WazuhClient whose HTTP GETs return the given responses in order (login skipped)."""
    import riskaware.wazuh as wz
    monkeypatch.setattr(wz.time, "sleep", lambda s: None)
    client = wz.WazuhClient(Settings(demo_mode=False))
    client._token = "t"
    calls = []

    def fake_get(url, **kw):
        calls.append(url)
        return responses.pop(0)
    client.http.get = fake_get
    return client, calls


def test_live_client_fetches_each_dataset_once(monkeypatch):
    items = {"data": {"affected_items": [{"id": "001", "name": "pc", "status": "active"}]}}
    client, calls = _live_client(monkeypatch, [_FakeResponse(200, items)])
    for _ in range(5):  # several controls ask for the agent list
        assert client.agents()[0]["name"] == "pc"
    assert len(calls) == 1


def test_live_client_retries_wazuh_internal_timeout(monkeypatch):
    busy = _FakeResponse(500, text='{"title": "Wazuh Internal Error", "detail": "Timeout executing API request"}')
    ok = _FakeResponse(200, {"data": {"affected_items": [{"policy_id": "cis", "score": 50}]}})
    client, calls = _live_client(monkeypatch, [busy, busy, ok])
    assert client.sca_policies("001")[0]["score"] == 50
    assert len(calls) == 3


def test_controls_do_not_pass_when_an_agent_is_missing():
    from riskaware.controls.network_ports import NetworkPorts
    # demo agent 003 is disconnected; with every risky port approved the result would otherwise be PASS
    r = NetworkPorts().run(DemoClient(), Settings(demo_mode=True, allowed_ports=[135, 445, 3389, 23]))
    assert r.status == "PARTIAL" and "hr-laptop-07" in r.summary


def test_firewall_judges_only_the_linux_firewall_tool_in_use():
    from riskaware.controls.firewall import FirewallReview
    checks = [
        {"title": "Ensure ufw service is enabled.", "result": "passed"},
        {"title": "Ensure ufw default deny firewall policy.", "result": "failed"},
        {"title": "Ensure ufw is uninstalled or disabled with nftables.", "result": "failed"},
        {"title": "Ensure nftables base chains exist.", "result": "failed"},
        {"title": "Ensure ufw is not in use with iptables.", "result": "failed"},
        {"title": "Ensure iptables default deny firewall policy.", "result": "failed"},
        {"title": "Ensure a single firewall configuration utility is in use.", "result": "passed"},
    ]
    kept = {c["title"] for c in FirewallReview().select(checks)}
    assert kept == {"Ensure ufw service is enabled.", "Ensure ufw default deny firewall policy.",
                    "Ensure a single firewall configuration utility is in use."}
