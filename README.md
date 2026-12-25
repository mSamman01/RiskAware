# RiskAware: NCA Telework Compliance Checks on Wazuh

[![tests](https://github.com/mSamman01/RiskAware/actions/workflows/tests.yml/badge.svg)](https://github.com/mSamman01/RiskAware/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

RiskAware checks an organization against eleven controls from Saudi Arabia's **NCA Telework Cybersecurity Controls (TCC-1:2021)**. It uses real security telemetry from a **Wazuh** SIEM, and for every control it reports whether the control is met and shows the evidence behind that result.

![Assessment page](docs/dashboard.png)

**See an example output:** [sample PDF report](docs/sample-report.pdf) (generated from the bundled demo data).

## What it checks

| TCC control | Requirement | Wazuh evidence used | Result |
|---|---|---|---|
| **2-1-1-1** | Up-to-date inventory of telework assets | Agent registry + syscollector inventory (OS, hardware, package count, last scan); flags agents not reporting and unsupported OS versions | PASS / PARTIAL / FAIL |
| **2-2-1-2** | Restrict concurrent logins by the same user | Windows logons (event 4624, console/RDP) and Linux SSH logins: same user from two different sources within a time window | PASS / FAIL |
| **2-2-1-3** | Secure identity and password management | **SCA** (CIS benchmark) checks on password length, history, complexity and account lockout | PASS / PARTIAL / FAIL |
| **2-3-1-1** | Apply security patches at least every three months | **Vulnerability Detection**: open CVEs per agent; Critical/High CVEs public for more than 90 days = missed patch cycle | PASS / PARTIAL / FAIL |
| **2-3-1-2** | Review configuration and hardening at least yearly | SCA policy summary per agent: last scan date and overall CIS score | PASS / PARTIAL / FAIL |
| **2-3-1-4** | Secure session management (lockout, timeout) | SCA checks on idle/inactivity limits, screen lock, RDP and SSH session timeouts | PASS / PARTIAL / FAIL |
| **2-4-1-1** | Restrict network services and ports | Syscollector port inventory: risky services (SMB, RDP, Telnet, databases…) listening on a network address | PASS / FAIL |
| **2-4-1-2** | Review firewall rules and configuration yearly | SCA firewall checks: Windows Defender Firewall profiles (state, inbound default, logging) and ufw on Linux | PASS / PARTIAL / FAIL |
| **2-4-1-3** | Protection against DDoS attacks | Flood-related alerts as supporting evidence; the protection itself sits at the ISP/firewall, so this is **MANUAL** with an evidence checklist | MANUAL |
| **2-11-1-2** | Monitor and analyse user behaviour | Brute force, non-existent users, account changes, sudo to root, logins outside business hours | PASS / PARTIAL / FAIL |
| **2-12-1-3** | 24/7 monitoring of telework systems | Manager services running, agents actually reporting (last keep-alive), events in every hour | PASS / PARTIAL / FAIL |

**Score:** PASS = 1, PARTIAL = 0.5, FAIL = 0, averaged over the automated controls. MANUAL controls appear in the report but do not count toward the score. The tool doesn't invent a percentage for something it can't measure.

## How it works

```
Wazuh agents (Windows / Linux endpoints)
        │
        ▼
Wazuh manager ──► Server API :55000  (agents, SCA results, service status)
        │
        ▼
Wazuh indexer ──► :9200             (stored alerts)
        │
        ▼
RiskAware ──► one check per TCC control ──► dashboard + history (SQLite) + PDF report
                                          └─► optional AI executive summary
```

```
riskaware/
  controls/          one file per TCC control  ← the core logic
                     (sca_checks.py: shared logic for controls judged from CIS benchmark checks)
  wazuh.py           Wazuh API + indexer client, and a demo client with sample data
  assessment.py      runs all controls and computes the score
  web.py             Flask dashboard (login, CSRF protection, history, PDF download)
  report.py          PDF report
  ai_summary.py      optional LLM summary (sends statuses only, never raw logs)
  storage.py         SQLite history
  demo_data/         sample Wazuh data for demo mode
tests/               unit tests (pytest)
```

## Quick start (demo mode, no Wazuh needed)

Requires Python 3.10 or newer.

```bash
python -m venv venv
venv\Scripts\activate            # Linux/macOS: source venv/bin/activate
pip install -r requirements.txt
copy .env.example .env           # Linux/macOS: cp .env.example .env
```

Open `.env`, set `ADMIN_PASSWORD`, then:

```bash
python -m riskaware web          # dashboard at http://127.0.0.1:5000
python -m riskaware assess --demo --pdf report.pdf   # or run it in the terminal (also saved to History)
```

## Connecting to your Wazuh server

1. In `.env`, set `DEMO_MODE=false` and fill in the `WAZUH_*` values.
   - The API user and password are in `wazuh-install-files/wazuh-passwords.txt` on the server.
   - For anything beyond a lab, create a dedicated **read-only** API user. RiskAware only reads data.
2. Test the connection:
   ```bash
   python -m riskaware check
   ```
3. Run `python -m riskaware web` and click **Run new assessment**.

### Producing test evidence in a lab

| To test | Do this |
|---|---|
| Concurrent logins (2-2-1-2) | SSH into a Linux agent as the same user from two different machines at the same time |
| User behaviour (2-11-1-2) | A few failed SSH logins, an SSH login as a non-existent user, `sudo useradd testuser`, `sudo su` |
| Password / session / hardening / firewall (2-2-1-3, 2-3-1-4, 2-3-1-2, 2-4-1-2) | Change local policy (`secpol.msc` on Windows) and re-run. SCA rescans every 12 h by default, or restart the agent |
| Network ports (2-4-1-1) | Start a risky service on a test VM, e.g. `sudo apt install telnetd`, and see it flagged |
| Patching (2-3-1-1) | Shows real CVEs as soon as Vulnerability Detection has scanned the agents; run updates and watch the count drop |
| 24/7 monitoring (2-12-1-3) | Stop an agent and see the control turn PARTIAL |

## Before and after in a real lab

I tested RiskAware on my home lab: a Wazuh 4.14 server in VirtualBox, with a Windows 11 laptop and an Ubuntu 24.04 VM as agents. After the first assessment, I fixed some findings and ran it again:

- **Windows:** firewall logging on all profiles, 15-minute idle lock and RDP session timeouts, account lockout and password-length rules, SMB sharing and NetBIOS turned off.
- **Ubuntu:** ufw firewall on, SSH and shell idle timeouts, sudo re-authentication timeout, stronger password rules.

![History page: before and after](docs/lab-before-after.png)

| Control | Before | After | Why it changed |
|---|---|---|---|
| 2-3-1-4 Session management | FAIL (5 of 15 checks) | PARTIAL (13 of 15) | Idle lock, RDP, SSH and shell timeouts |
| 2-4-1-2 Firewall review | FAIL | PARTIAL (24 of 29) | Logging on every Windows profile; ufw enabled with default-deny inbound |
| 2-2-1-3 Passwords | FAIL (28% of checks) | FAIL (44%) | Lockout, length and history rules; the rest are enterprise Group Policy settings |
| 2-3-1-2 Hardening | PARTIAL (CIS 26% / 47%) | PARTIAL (CIS 31% / 55%) | Overall CIS scores for Windows / Ubuntu |
| 2-4-1-1 Ports | FAIL (135, 139, 445) | FAIL (135, 445) | NetBIOS closed; SMB fully closes after a reboot; RPC 135 is required by Windows, so it needs a documented exception (`ALLOWED_PORTS`) |
| 2-2-1-2, 2-11-1-2 | PARTIAL, FAIL | PASS, PARTIAL | Login activity was available to analyse; RiskAware also flagged the hardening script's own `useradd` and `sudo` |
| **Score** | **25%** | **45%** | |

Unchanged, as expected: patching (2-3-1-1, no updates were installed in this round) and 24/7 monitoring (2-12-1-3, the lab VM does not run around the clock).

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

## Security notes

- Secrets only live in `.env`, which git ignores. Nothing sensitive is in the code.
- The dashboard requires a login, protects every form with a CSRF token, and listens on `127.0.0.1` only.
- The optional AI summary sends only control IDs, statuses and summaries to the LLM. Usernames, IPs and raw logs never leave your network.
- `WAZUH_VERIFY_SSL=false` is fine for a lab with self-signed certificates. Otherwise point it at Wazuh's `root-ca.pem`.

## Limitations

- This is an evidence-based **self-assessment**. It supports an official NCA audit but does not replace one.
- 2-2-1-2 detects concurrent sessions that actually happened. Proving that a technical restriction is configured still needs the GPO/VPN settings as evidence.
- It only sees endpoints that run a Wazuh agent.

## Project history

RiskAware started as our graduation project at **King Abdulaziz University** (Faculty of Computing and Information Technology, 2024–2025), supervised by **Dr. Emad Al-Bassam**. The team was Mazen Albalawi, Mohammed Samman and Raed Abdelaal.

The first version trained ML models on public datasets (CICIDS2017, leaked-password lists, synthetic login data) and scored uploaded CSV files. **Version 2 is a redesign:** it replaces those models with checks against live Wazuh telemetry, so each result is tied to real evidence from the monitored environment.

## License

[MIT](LICENSE)
