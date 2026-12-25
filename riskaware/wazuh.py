"""Data sources: a live Wazuh deployment, or bundled demo data.

Both clients expose the same five methods, so the controls never need to know
which one they are talking to:

    agents()                 -> list of agents (id, name, status, lastKeepAlive, os)
    manager_status()         -> {"wazuh-analysisd": "running", ...}
    sca_checks(agent_id)     -> list of SCA checks, each with its policy name
    alerts(hours, ...)       -> list of alert documents from the indexer
    hourly_alert_counts(h)   -> alert count for each of the last h hours
    sca_policies(agent_id)   -> SCA policy summaries (score, passed, failed, last scan)
    inventory(agent_id)      -> {"os": {...}, "hardware": {...}, "packages": int, "ports": [...]}
    vulnerabilities()        -> open CVEs from Vulnerability Detection, or None if it is not enabled
"""
import json
import time
import warnings
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

DEMO_DIR = Path(__file__).resolve().parent / "demo_data"
ALERTS_INDEX = "wazuh-alerts-*"
VULN_INDEX = "wazuh-states-vulnerabilities-*"


class WazuhError(Exception):
    pass


def _with_retry(send):
    """Wazuh can be slow right after agents restart (rescans); retry a timed-out request once."""
    try:
        return send()
    except (requests.exceptions.Timeout, requests.exceptions.ConnectionError):
        return send()


def parse_timestamp(value: str) -> datetime:
    """Wazuh writes timestamps like 2026-12-13T16:40:12.123+0000."""
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _matches(alert, rule_ids=None, groups=None, description_contains=None):
    rule = alert.get("rule", {})
    if rule_ids and int(rule.get("id", 0)) in rule_ids:
        return True
    if groups and set(rule.get("groups", [])) & set(groups):
        return True
    if description_contains and description_contains.lower() in rule.get("description", "").lower():
        return True
    return not (rule_ids or groups or description_contains)


class WazuhClient:
    """Talks to the Wazuh server API (55000) and the Wazuh indexer (9200)."""

    def __init__(self, settings):
        self.s = settings
        self.http = requests.Session()
        self.http.verify = settings.verify_ssl
        self._token = None
        self._cache = {}
        if settings.verify_ssl is False:
            # Lab installs use self-signed certificates. Point WAZUH_VERIFY_SSL
            # at root-ca.pem to turn verification on.
            warnings.filterwarnings("ignore", message="Unverified HTTPS request")

    # ---------- server API ----------
    def _login(self):
        r = self.http.post(
            f"{self.s.wazuh_api_url}/security/user/authenticate",
            auth=(self.s.wazuh_api_user, self.s.wazuh_api_password),
            timeout=15,
        )
        if r.status_code != 200:
            raise WazuhError(f"Wazuh API login failed (HTTP {r.status_code}). Check WAZUH_API_USER/PASSWORD.")
        self._token = r.json()["data"]["token"]

    def _api_get(self, path, params=None, retry=True):
        if not self._token:
            self._login()
        for attempt in range(3):
            r = _with_retry(lambda: self.http.get(
                f"{self.s.wazuh_api_url}{path}",
                headers={"Authorization": f"Bearer {self._token}"},
                params=params,
                timeout=self.s.api_timeout,
            ))
            # Busy manager (e.g. right after agents restart): Wazuh answers 500 "Timeout executing API request"
            if r.status_code == 500 and "Timeout" in r.text and attempt < 2:
                time.sleep(10)
                continue
            break
        if r.status_code == 401 and retry:  # token expired (15 min default)
            self._token = None
            return self._api_get(path, params, retry=False)
        if r.status_code != 200:
            raise WazuhError(f"GET {path} failed (HTTP {r.status_code}): {r.text[:200]}")
        return r.json()["data"]

    def _cached(self, key, fetch):
        """Several controls need the same data; fetch it once per assessment."""
        if key not in self._cache:
            self._cache[key] = fetch()
        return self._cache[key]

    def agents(self):
        return self._cached("agents", self._agents)

    def sca_checks(self, agent_id):
        return self._cached(("sca_checks", agent_id), lambda: self._sca_checks(agent_id))

    def sca_policies(self, agent_id):
        return self._cached(("sca_policies", agent_id), lambda: self._api_get(f"/sca/{agent_id}")["affected_items"])

    def inventory(self, agent_id):
        return self._cached(("inventory", agent_id), lambda: self._inventory(agent_id))

    def vulnerabilities(self):
        return self._cached("vulnerabilities", self._vulnerabilities)

    def _agents(self):
        data = self._api_get("/agents", {"limit": 500, "select": "id,name,ip,status,lastKeepAlive,os.name,os.version,os.platform"})
        return data["affected_items"]

    def manager_status(self):
        return self._api_get("/manager/status")["affected_items"][0]

    def _sca_checks(self, agent_id):
        checks = []
        for policy in self.sca_policies(agent_id):
            data = self._api_get(f"/sca/{agent_id}/checks/{policy['policy_id']}", {"limit": 1000})
            for check in data["affected_items"]:
                check["policy"] = policy.get("name", policy["policy_id"])
                checks.append(check)
        return checks

    def _inventory(self, agent_id):
        def first(kind):
            items = self._api_get(f"/syscollector/{agent_id}/{kind}")["affected_items"]
            return items[0] if items else {}
        ports = self._api_get(f"/syscollector/{agent_id}/ports", {"limit": 1000})["affected_items"]
        packages = self._api_get(f"/syscollector/{agent_id}/packages", {"limit": 1})["total_affected_items"]
        return {"os": first("os"), "hardware": first("hardware"), "packages": packages, "ports": ports}

    # ---------- indexer ----------
    def _search(self, body, index=ALERTS_INDEX):
        r = _with_retry(lambda: self.http.post(
            f"{self.s.indexer_url}/{index}/_search",
            auth=(self.s.indexer_user, self.s.indexer_password),
            json=body,
            timeout=self.s.api_timeout,
        ))
        if r.status_code != 200:
            raise WazuhError(f"Indexer search failed (HTTP {r.status_code}): {r.text[:200]}")
        return r.json()

    def alerts(self, hours, rule_ids=None, groups=None, description_contains=None, size=10000):
        should = []
        if rule_ids:
            should.append({"terms": {"rule.id": [str(i) for i in rule_ids]}})
        if groups:
            should.append({"terms": {"rule.groups": list(groups)}})
        if description_contains:
            should.append({"wildcard": {"rule.description": {
                "value": f"*{description_contains}*", "case_insensitive": True}}})
        query = {"bool": {"filter": [{"range": {"timestamp": {"gte": f"now-{hours}h"}}}]}}
        if should:
            query["bool"]["should"] = should
            query["bool"]["minimum_should_match"] = 1
        body = {"size": size, "sort": [{"timestamp": "asc"}], "query": query}
        return [hit["_source"] for hit in self._search(body)["hits"]["hits"]]

    def hourly_alert_counts(self, hours):
        body = {
            "size": 0,
            "query": {"range": {"timestamp": {"gte": f"now-{hours}h"}}},
            "aggs": {"per_hour": {"date_histogram": {
                "field": "timestamp", "fixed_interval": "1h", "min_doc_count": 0,
                "extended_bounds": {"min": f"now-{hours}h", "max": "now"}}}},
        }
        buckets = self._search(body)["aggregations"]["per_hour"]["buckets"]
        return [b["doc_count"] for b in buckets][-hours:]

    def _vulnerabilities(self):
        r = self.http.get(f"{self.s.indexer_url}/_cat/indices/{VULN_INDEX}", params={"format": "json"},
                          auth=(self.s.indexer_user, self.s.indexer_password), timeout=30)
        if r.status_code != 200 or not r.json():
            return None  # Vulnerability Detection is not enabled
        hits = self._search({"size": 10000, "query": {"match_all": {}}}, index=VULN_INDEX)["hits"]["hits"]
        return [h["_source"] for h in hits]


class DemoClient:
    """Serves the sample data in riskaware/demo_data/ so the tool runs without Wazuh.

    Alert times are stored as "minutes_ago" and turned into real timestamps at
    load time, so the demo always looks recent.
    """

    def __init__(self, settings=None, data_dir=DEMO_DIR):
        self.dir = Path(data_dir)
        now = datetime.now(timezone.utc)
        self._alerts = []
        for alert in self._load("alerts.json"):
            alert = dict(alert)
            ts = now - timedelta(minutes=alert.pop("minutes_ago"))
            alert["timestamp"] = ts.strftime("%Y-%m-%dT%H:%M:%S.000+0000")
            self._alerts.append(alert)
        self._alerts.sort(key=lambda a: a["timestamp"])

    def _load(self, name):
        with open(self.dir / name, encoding="utf-8") as f:
            return json.load(f)

    def agents(self):
        now = datetime.now(timezone.utc)
        agents = []
        for a in self._load("agents.json"):
            a = dict(a)
            a["lastKeepAlive"] = (now - timedelta(minutes=a.pop("keepalive_minutes_ago"))).strftime(
                "%Y-%m-%dT%H:%M:%S+00:00")
            agents.append(a)
        return agents

    def manager_status(self):
        return self._load("manager_status.json")

    def sca_checks(self, agent_id):
        return self._load("sca.json").get(agent_id, [])

    def sca_policies(self, agent_id):
        now = datetime.now(timezone.utc)
        out = []
        for p in self._load("sca_policies.json").get(agent_id, []):
            p = dict(p)
            p["end_scan"] = (now - timedelta(days=p.pop("days_ago"))).strftime("%Y-%m-%dT%H:%M:%S+00:00")
            out.append(p)
        return out

    def inventory(self, agent_id):
        now = datetime.now(timezone.utc)
        inv = self._load("inventory.json").get(agent_id, {"os": {}, "hardware": {}, "packages": 0, "ports": []})
        inv = json.loads(json.dumps(inv))
        if "scan_days_ago" in inv:
            inv["os"]["scan"] = {"time": (now - timedelta(days=inv.pop("scan_days_ago"))).strftime(
                "%Y-%m-%dT%H:%M:%S+00:00")}
        return inv

    def vulnerabilities(self):
        now = datetime.now(timezone.utc)
        out = []
        for v in self._load("vulnerabilities.json"):
            v = json.loads(json.dumps(v))
            v["vulnerability"]["published_at"] = (now - timedelta(days=v.pop("published_days_ago"))).strftime(
                "%Y-%m-%dT%H:%M:%SZ")
            out.append(v)
        return out

    def alerts(self, hours, rule_ids=None, groups=None, description_contains=None, size=10000):
        since = datetime.now(timezone.utc) - timedelta(hours=hours)
        return [a for a in self._alerts
                if parse_timestamp(a["timestamp"]) >= since
                and _matches(a, rule_ids, groups, description_contains)][:size]

    def hourly_alert_counts(self, hours):
        now = datetime.now(timezone.utc)
        counts = [0] * hours
        for a in self._alerts:
            age_h = int((now - parse_timestamp(a["timestamp"])).total_seconds() // 3600)
            if 0 <= age_h < hours:
                counts[hours - 1 - age_h] += 1
        return counts


def get_client(settings):
    return DemoClient(settings) if settings.demo_mode else WazuhClient(settings)
