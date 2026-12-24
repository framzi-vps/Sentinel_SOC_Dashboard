# SENTINEL: a local SOC dashboard for one computer

![Overview page in demo mode](docs/screenshots/overview.png)

SENTINEL is a small Security Operations Center (SOC) console that watches **the computer it runs on**. It collects
network connections, DNS lookups, logins and sudo use. It runs detection rules mapped to MITRE ATT&CK and raises alerts
that you triage in a browser, the same way an analyst works an alert queue in a real SOC.

It was built for **hands-on practice**. Activity happens on the machine (real, or simulated safely on purpose), you
investigate the alert, act on it and write down what you found. Your findings and actions can then be checked: did you
reach the right conclusion, and did your mitigation actually stop the activity? See
[Practising investigations](#practising-investigations) below.

> **What it is not:** SENTINEL is a monitoring and detection tool for a single host. It does **not** block attacks,
> it is not antivirus, and it does not make a network "unhackable". It helps you see and understand what happens.

## Screenshots
All taken in demo mode, so every user, address and alert is simulated.

| | |
|---|---|
| **Alerts:** the triage queue<br>![Alerts page](docs/screenshots/alerts.png) | **Alert details:** evidence, guidance and notes<br>![Alert details](docs/screenshots/alert-detail.png) |
| **Logins & Sessions**<br>![Logins page](docs/screenshots/logins.png) | **Investigate:** offline phishing check<br>![Investigate page](docs/screenshots/investigate.png) |

---

## Contents
1. [Requirements](#requirements)
2. [Install](#install) ([Linux](#linux), [macOS](#macos), [Windows](#windows))
3. [Demo: random alerts](#demo-random-alerts)
4. [First run](#first-run)
5. [Optional: packet capture (DNS + inbound scans)](#optional-packet-capture-dns--inbound-scans)
6. [Pages](#pages)
7. [Working an alert](#working-an-alert)
8. [Practising investigations](#practising-investigations)
9. [Detection rules](#detection-rules)
10. [Privacy and offline defaults](#privacy-and-offline-defaults)
11. [Security model](#security-model)
12. [Commands](#commands)
13. [Running the tests](#running-the-tests)
14. [Project layout](#project-layout)
15. [Known limits and blind spots](#known-limits-and-blind-spots)
16. [Uninstall](#uninstall)

---

## Requirements
- Python 3.10 or newer (developed on 3.12)
- A modern browser
- Internet access during install, to download the Python packages. Running it needs none.

| Feature | Linux | macOS | Windows |
|---|---|---|---|
| Demo with random alerts | yes | yes | yes |
| Network connections, listening ports, bandwidth | yes | your own processes only | yes |
| Investigate page, phishing analysis | yes | yes | yes |
| Logins, SSH, sudo | yes | no | no |
| Startup changes (cron, services, SSH keys) | yes | cron, shell files and SSH keys | no |
| DNS lookups and port scans (packet capture) | yes, after `setup_capture.sh` | not supported | not supported |

SENTINEL was built and is used on Linux Mint. Features that are missing on your system show as off on the
Settings & Health page.

## Install
### Linux
```bash
sudo apt install git python3-venv        # Debian, Ubuntu, Mint; use your own package manager elsewhere
git clone https://github.com/framzi-vps/Sentinel_SOC_Dashboard.git sentinel-soc
cd sentinel-soc
./install.sh
./soc demo                               # or ./soc to monitor this computer
```
To see logins and sudo, your user must be able to read `/var/log/auth.log` or the journal. On Debian-based systems:
`sudo usermod -aG adm $USER`, then log out and back in.

### macOS
Install Python from [python.org](https://www.python.org/downloads/macos/) or with `brew install python`, then in Terminal:
```bash
git clone https://github.com/framzi-vps/Sentinel_SOC_Dashboard.git sentinel-soc
cd sentinel-soc
./install.sh
./soc demo                               # or ./soc to monitor this computer
```

### Windows
Install [Python](https://www.python.org/downloads/windows/) (tick **Add python.exe to PATH**) and
[Git](https://git-scm.com/download/win), then in PowerShell:
```powershell
git clone https://github.com/framzi-vps/Sentinel_SOC_Dashboard.git sentinel-soc
cd sentinel-soc
powershell -ExecutionPolicy Bypass -File install.ps1
.\soc.cmd demo                               # or .\soc.cmd to monitor this computer
```

No Git? Use **Code > Download ZIP** on the GitHub page, unzip it, open a terminal in that folder and start at the
install step. If Linux or macOS then says "permission denied", run `sh install.sh`.

Commands below are written `./soc ...`. On Windows type `.\soc.cmd ...` instead.

## Demo: random alerts
`./soc demo` starts a second, separate dashboard and fills it with random incidents of the kinds you choose. Run it without
options and it asks. Nothing on your computer is monitored or changed, and the demo keeps its own data in `demo-data/`
on port 7778, so it can run next to the live dashboard.

```bash
./soc demo                                  # choose from a menu
./soc demo --types ssh,login,bandwidth      # only these kinds
./soc demo --types all --every 5-15         # everything, one incident every 5 to 15 seconds
./soc demo --types ssh --count 3            # three incidents, then only normal activity
./soc demo --stop                           # stop it
./soc demo --reset                          # stop it and delete the demo data
```
Running it again with other options changes a running demo. `--seed 42` repeats the same choice of incidents.

| Type | What it simulates |
|---|---|
| `ssh` | SSH brute force from one or many addresses, sometimes ending in a successful login |
| `login` | Repeated wrong passwords at the login screen or sudo |
| `account` | New user, user added to an admin group, first use of sudo |
| `bandwidth` | Sudden upload or download spike (the alert follows within 30 seconds) |
| `portscan` | One address probing many ports |
| `listener` | A program opening a new listening port |
| `c2` | Connection to a remote-control port, or regular call-home traffic |
| `malware` | A program in `/tmp` using the network, or a blocklisted address |
| `dns` | Random-looking names, bursts of failed lookups, DNS tunnelling |
| `phishing` | A look-alike website |
| `persistence` | New cron job, service, autostart entry or SSH key |

The generator creates events and the normal detection rules raise the alerts. All addresses are from documentation
ranges and all domains end in `.example`. To add your own type, write one function in `simulator/scenarios.py`.

## First run
```bash
./soc          # starts the server on http://127.0.0.1:7777 and opens your browser with a one-time login link
```
- The login link works once and expires after 120 seconds. If the browser tab is closed, run `./soc open` for a new link.
- `./soc status` shows whether it is running.
- Data is kept for 7 days (`retention_days`), then pruned automatically.
- Threat-intel feeds are not included. The blocklist rules stay quiet until you set `"feed_updates": true` in
  `data/config.json` and restart (see [Privacy](#privacy-and-offline-defaults)).

## Optional: packet capture (DNS + inbound scans)
Linux only. It needs `getcap`/`setcap` (package `libcap2-bin`).

Without capture, SENTINEL still sees connections (per process), listeners and logins. With capture, it also sees DNS
lookups, inbound connection attempts (port scans), DNS tunnelling and encrypted-DNS use.
```bash
sudo ./setup_capture.sh --dry-run   # show what it would do
sudo ./setup_capture.sh             # install the capture interpreter
./soc restart && ./soc status           # should say: packet capture: enabled
```
What the script does, so you can judge it before running it as root:
- It copies the **system** Python (`/usr/bin/python3.X`, root-owned) to `/usr/local/lib/sentinel/python3-capture`.
  The copy's directory is root-owned, and the file is mode `0750` and executable only by your group.
- It grants that copy **only** `cap_net_raw` (raw sockets). No other capability is granted, and nothing under the project
  folder or `.venv` is executed, sourced or modified as root.
- `soc` uses the copy only if it is still root-owned, not writable, holds exactly `cap_net_raw` and matches the venv's
  Python version. Otherwise it falls back to the normal, unprivileged Python.
- Capture is not promiscuous: it sees this computer's own traffic only.
- Undo: `sudo ./setup_capture.sh --undo`. Re-run the script after a system Python upgrade (`--status` reports a stale copy).

Residual risk: any program running as your user can run the capture copy and sniff this host's traffic. Do not install
it on a shared account.

## Pages
| Page | What you see |
|---|---|
| **Overview** | KPIs (open alerts by severity, events, failed logins, DNS queries), activity charts, top talkers |
| **Network** | Live connections per process, listening ports, DNS log and stats, bandwidth |
| **Alerts** | The triage queue. Click an alert for the drawer: description, MITRE technique, evidence, related events, "What to do" guidance, notes and the full status/notes **History** |
| **Logins & Sessions** | Logins, SSH, sudo, session opens/closes, failed-login stats |
| **Investigate** | Look up an IP, domain or URL, or upload an `.eml` file. Offline by default; deep checks (WHOIS/DNS/TLS/HTTP) and reverse DNS run only when you click their buttons, and the page lists every outside service contacted |
| **Settings & Health** | Health of each module, effective settings, privacy toggles, API keys (write-only), intel feed ages and sources, allowlist |

## Working an alert
Alert statuses: **open** → **investigating** → one of:
- **resolved**: it was real and you handled it
- **closed**: benign and expected
- **false_positive**: the rule was wrong; consider an allowlist entry

Suggested routine for every alert (also in `docs/RUNBOOK.md`, with per-rule guidance):
1. Read the evidence and description.
2. Check the timeline: what else happened within ±5 minutes?
3. Pivot on the entity (IP, domain, process, user) with **Investigate**.
4. Decide, and contain if it is real (kill the process, block the IP, revert the account change, and so on).
5. **Write a note saying what you found and what you did.** Every status change and note edit is kept in an
   append-only history, so your reasoning is preserved.

Allowlist entries can't be too broad: patterns like `*`, `0.0.0.0/0` or `*.com` are refused. Before you save an entry,
the dialog shows how many events from the last 24 h it would have matched.

## Practising investigations
SENTINEL is meant to be used as a **training range on your own computer**, together with an AI assistant (Claude) or a
friend acting as the "red team":

1. **Scenario.** The red team creates **harmless but real** activity on the machine that a rule will catch. For example:
   a listener on an unusual port, a burst of wrong sudo passwords, a lookup of a random-looking domain, a test user
   added to a group, or traffic from a program running in `/tmp`. You are told an exercise has started, but not what it is.
2. **Detect and investigate.** Work the alert in SENTINEL: evidence, timeline, Investigate, runbook.
3. **Respond.** Contain it on the real system (`kill`, `ufw deny`, `deluser`, remove a cron entry, and so on) and set
   the alert status.
4. **Report.** Write your findings in the alert notes (what happened, how you know, what you did), or give them to the
   red team directly.
5. **Review.** The red team checks two things:
   - **Conclusion:** your notes and status against the scenario's answer key (kept outside the app, e.g. `~/soc-exercises/`).
   - **Mitigation:** whether the activity really stopped: the process is gone, the port is closed, the firewall rule
     exists, the account was removed, and the activity did not come back.

Ground rules for scenarios:
- **Use real, harmless activity, never fake rows written into the database.** Fake rows put alerts in your real queue
  that look exactly like real attacks. This happened once during development: test data showed up as a critical
  "SSH brute force SUCCEEDED" alert. The database now refuses connections from test code.
- Scenarios use only local or documentation-range addresses (127.0.0.1, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
  and `example.*` domains. Nothing is sent to real third-party hosts.
- Anything a scenario creates (users, cron entries, files, processes) is listed in the answer key and removed afterwards.
- Changes that need `sudo` (such as adding a user) are only made with the machine owner's consent for that exercise.

## Detection rules
| Rule | Default severity | MITRE | Fires on |
|---|---|---|---|
| ssh_bruteforce | 3 (4 if a login then succeeds) | T1110 / T1078 | Repeated SSH failures per IP, /24 or /64, or per user across networks |
| local_auth_bruteforce | 2 | T1110 | Repeated local/sudo authentication failures |
| privilege_change | 3 | T1136 | New users, group changes, first sudo use |
| port_scan | 2 | T1046 | One source probing many ports (needs capture or inbound connections) |
| blocklisted_ip / blocklisted_domain | 3 | T1071 | Contact with an IP or domain on a loaded threat feed |
| new_listener | 3 | TA0011 | A new listening port on any non-loopback address |
| suspicious_port_outbound | 3 | T1571 | Outbound to ports such as 4444 (Metasploit default) |
| beaconing | 2 | T1071 | A process contacting one destination at a regular interval |
| dga_like_domain | 1 | T1568 | Random-looking domains, NXDOMAIN bursts |
| dns_tunnel | 2 | T1071.004 | Long or high-entropy DNS query patterns |
| phishing_domain / phishing_analysis | 2 / 1 | T1566 | Look-alike or malicious domains, URLs and e-mails |
| unusual_process_network | 3 | TA0002 / T1070.004 / T1036.005 | Network use by programs in /tmp or /dev/shm, by deleted programs, or by programs posing as system daemons |
| bandwidth_spike | 2 (1 for downloads) | TA0010 / T1105 | One-minute upload or download average far above the recent normal level |
| persistence | 1-3 | T1053 / T1543 / T1547 / T1546 / T1098 / T1574 | New or changed cron jobs, services, autostart entries, shell files, SSH keys, library preloads |
| sniffer_flood | n/a | T1498 | Packet floods (rate-limited and summarised) |

Background noise (system daemons, updaters, CDNs) is filtered by `detectors/botfilter.py`. A daemon is only trusted
when its program file is a root-owned system file and it uses that daemon's known ports. After an `apt upgrade`,
programs still running from the replaced file are recognised and don't raise "deleted binary" alerts. A deleted program
in `/tmp` or a home folder still does.

## Privacy and offline defaults
Settings live in `data/config.json` (mode `0600`) and are shown on the Settings page.
| Setting | Default | Meaning |
|---|---|---|
| `feed_updates` | `false` | No blocklist or country-database downloads; the copies in `data/intel/` are used and age over time |
| `online_lookups` | `false` | Never sends IPs or domains to AbuseIPDB, VirusTotal, urlscan or Team Cymru |
| `syn_rdns` | `false` | No reverse-DNS lookups on inbound scanners |
| `retention_days` | `7` | Events and closed alerts older than this are deleted |
| `api_keys` | empty | `abuseipdb`, `virustotal`, `urlscan`, `abusech`. Encrypted with AES-256-GCM; the master key is in your system keyring, which is required to save keys |

URLhaus is downloaded from the official abuse.ch source when an `abusech` key is set; otherwise a mirror is used and
labelled "mirror". Investigate deep checks block private and loopback targets.

## Security model
- Listens on **127.0.0.1 only**; requests with any other `Host` are rejected, which blocks DNS rebinding.
- Login via a one-time link from `soc`; session cookie `HttpOnly`, `SameSite=Strict`.
- Every change needs a per-launch token, and changes from other sites are refused (CSRF).
- Strict Content-Security-Policy, no inline scripts, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`.
  All server data is escaped in the UI.
- `data/` is `0700`, and the database, config and keys are `0600`.
- Runs as your normal user. The only privilege is the optional `cap_net_raw` on a separate, root-owned Python copy.
- Shell commands are run without `shell=True`, and attacker-controlled log text (usernames, sudo commands) is parsed
  defensively so it can't spoof the source IP or hide activity.

## Commands
```bash
./soc              # start (if needed) and open the browser
./soc open         # new one-time login link for a running server
./soc status       # running? capture enabled?
./soc restart      # restart the server (e.g. after setup_capture.sh)
./soc stop
./soc logs         # follow data/soc.log
./soc demo         # demo dashboard with random alerts
```

## Running the tests
```bash
tests/run_all.sh                          # Linux: all suites, no network needed
.venv/bin/python tests/smoke.py demo      # any system: start the demo, wait for alerts, stop it
```
On Windows use `.venv\Scripts\python.exe tests\smoke.py demo`. `.github/workflows/test.yml` runs the installer and the smoke
tests on Linux, macOS and Windows for every push. Tests use temporary databases; `core/db.py` refuses to open the live
database from test code. The UI tests need Chrome and are skipped without it.

## Project layout
```
soc, soc.cmd, soc.py     launchers (Linux, Windows, portable)
install.sh, install.ps1  installers
simulate.py, simulator/  demo mode: options, random alert scenarios
app.py                   Flask app: auth, CSRF/Host checks, security headers, core API
core/                    db (SQLite, WAL), config, secrets (AES-GCM), event bus, module registry
collectors/              connections, logins, persistence, sniffer (DNS/SYN)
detectors/               rules.py (detection rules), bandwidth.py (spikes), botfilter.py (noise)
intel/reputation.py      threat feeds, IP/domain reputation, optional online lookups
phishing/                domain/URL/.eml analysis, Thunderbird mailbox scan
static/                  single-page UI; vendor/echarts.min.js is Apache ECharts (Apache License 2.0)
setup_capture.sh         optional packet-capture setup (Linux, root)
docs/RUNBOOK.md          what to do for each alert
tests/                   test suites and smoke test
data/, demo-data/        runtime data, created on first run; private and ignored by Git
```

## Known limits and blind spots
- Single host only; no agent on other machines and no network-wide view.
- Monitoring only: nothing is blocked automatically.
- DNS-over-HTTPS (e.g. Chrome's secure DNS) is invisible to DNS capture; DNS-over-TLS is only flagged as "encrypted DNS".
- Without capture there are no DNS or port-scan detections.
- Other users' processes may show as "unknown" (no root).
- Traffic inside a VPN tunnel is seen per process, not per inner destination.
- Bandwidth spikes are measured for the whole computer, not per process or destination.
- The live dashboard learns normal bandwidth for 10 minutes after each start before it can alert.
- With `feed_updates=false` the blocklists slowly go out of date.

## Uninstall
```bash
./soc stop
./soc demo --reset
sudo ./setup_capture.sh --undo      # Linux, only if you installed capture
```
Then delete the folder; that removes the app and everything it collected. If you saved API keys, also remove the entry
`sentinel-soc / master-key` from your system keyring (Keychain on macOS, Credential Manager on Windows).
