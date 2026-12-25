"""TCC 2-4-1-1: Restrict network services, protocols and ports used for remote access.

Uses Wazuh's port inventory (syscollector): every TCP port an endpoint is
listening on from the network. Risky services are flagged unless you list them
in ALLOWED_PORTS.
"""
from .base import FAIL, MANUAL, PASS, Control

RISKY_PORTS = {
    21: "FTP (clear-text)", 23: "Telnet (clear-text)", 135: "MS RPC", 139: "NetBIOS", 445: "SMB",
    1433: "MS SQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM (HTTP)",
    5986: "WinRM (HTTPS)", 6379: "Redis", 9200: "Elasticsearch/OpenSearch", 27017: "MongoDB",
}
LOOPBACK = ("127.", "::1", "localhost")


def exposed_ports(ports):
    """Listening TCP ports bound to a network address (not loopback)."""
    out = {}
    for p in ports:
        if p.get("state") != "listening" or not str(p.get("protocol", "")).startswith("tcp"):
            continue
        local = p.get("local", {})
        ip = str(local.get("ip", ""))
        if ip.startswith(LOOPBACK):
            continue
        port = int(local.get("port", 0))
        out.setdefault(port, p.get("process") or "-")
    return out


class NetworkPorts(Control):
    control_id = "2-4-1-1"
    title = "Restricting network services and ports"
    requirement = "Restrict network services, protocols and ports used for remote access; open them only based on need."

    def run(self, client, settings):
        active, missing = self.endpoints(client)
        return self.not_assessed(self._run(client, settings, active), missing)

    def _run(self, client, settings, active):
        evidence, agents_with_data, total_open = [], 0, 0
        for agent in active:
            ports = exposed_ports(client.inventory(agent["id"]).get("ports", []))
            if not ports:
                continue
            agents_with_data += 1
            total_open += len(ports)
            for port, process in sorted(ports.items()):
                if port in RISKY_PORTS and port not in settings.allowed_ports:
                    evidence.append({"agent": agent["name"], "port": port, "service": RISKY_PORTS[port],
                                     "process": process})

        if agents_with_data == 0:
            return self.result(MANUAL, "No port inventory was found. Make sure the syscollector module (with "
                               "ports enabled) runs on the agents.", automated=False)
        if evidence:
            return self.result(
                FAIL,
                f"{len(evidence)} risky service(s) are reachable from the network ({total_open} listening ports "
                f"on {agents_with_data} agent(s)).",
                evidence,
                "Close or firewall each listed service, or restrict it to the VPN/management network. If a "
                "service is genuinely needed, document the approval and add the port to ALLOWED_PORTS.")
        return self.result(PASS, f"No risky services exposed: {total_open} listening ports on {agents_with_data} "
                           "agent(s) checked.", recommendation="Re-check after installing new software.")
