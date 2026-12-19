"""TCC 2-1-1-1: Maintain an up-to-date inventory of telework assets.

Uses Wazuh's built-in inventory (syscollector) and agent registry. The
evidence table is the inventory itself.
"""
from datetime import datetime, timezone

from .base import FAIL, PARTIAL, PASS, Control
from ..wazuh import parse_timestamp

UNSUPPORTED_OS = ("windows 7", "windows 8", "windows 10", "windows xp", "server 2008", "server 2012",
                  "ubuntu 18.04", "ubuntu 16.04", "centos linux 7")


class AssetInventory(Control):
    control_id = "2-1-1-1"
    title = "Inventory of telework assets"
    requirement = "Identify and maintain an annually-updated inventory of telework information and technology assets."

    def run(self, client, settings):
        now = datetime.now(timezone.utc)
        rows, issues = [], []
        for agent in client.agents():
            if agent["id"] == "000":
                continue
            inv = client.inventory(agent["id"]) if agent.get("status") == "active" else {}
            os_info = inv.get("os") or {}
            os_name = " ".join(x for x in (os_info.get("os", {}).get("name"), os_info.get("os", {}).get("version"))
                               if x) or " ".join(x for x in (agent.get("os", {}).get("name"),
                                                             agent.get("os", {}).get("version")) if x) or "-"
            hw = inv.get("hardware") or {}
            ram_gb = round(hw.get("ram", {}).get("total", 0) / 1024 / 1024, 1) if hw.get("ram") else "-"
            scan = os_info.get("scan", {}).get("time")
            age = (now - parse_timestamp(scan)).days if scan else None

            notes = []
            if agent.get("status") != "active":
                notes.append(f"agent {agent.get('status')}")
            elif age is None:
                notes.append("no inventory data")
            elif age > settings.inventory_max_age_days:
                notes.append(f"inventory {age} days old")
            if any(u in os_name.lower() for u in UNSUPPORTED_OS):
                notes.append("unsupported OS")
            issues += notes

            rows.append({"agent": agent["name"], "ip": agent.get("ip", "-"), "os": os_name,
                         "cpu_cores": (hw.get("cpu") or {}).get("cores", "-"), "ram_gb": ram_gb,
                         "packages": inv.get("packages", "-"),
                         "last_inventory": f"{age} day(s) ago" if age is not None else "-",
                         "issues": ", ".join(notes) or "-"})

        rec = ("Reconnect or retire assets that are not reporting, replace unsupported operating systems, and "
               "export this inventory at least once a year for the asset register.")
        if not rows:
            return self.result(FAIL, "No telework endpoints are registered in Wazuh, so there is no asset "
                               "inventory.", recommendation=rec)
        if issues:
            flagged = sum(1 for r in rows if r["issues"] != "-")
            return self.result(PARTIAL, f"{len(rows)} asset(s) inventoried; {flagged} need attention "
                               f"({', '.join(sorted(set(issues)))}).", rows, rec)
        return self.result(PASS, f"{len(rows)} asset(s) inventoried with current hardware and software data.",
                           rows, "Export this inventory yearly for the asset register.")
