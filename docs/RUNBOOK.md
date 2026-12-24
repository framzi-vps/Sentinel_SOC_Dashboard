# SENTINEL analyst runbook

Statuses: **open** → **investigating** → **resolved** (real threat, handled) / **closed** (benign, expected) / **false_positive** (rule was wrong; consider allowlisting).
For every alert: 1) read the evidence, 2) check the timeline (what else happened ±5 min), 3) pivot on the entity (Investigate), 4) decide, 5) write a note saying why.

| Rule | Verify | Contain if real | Usually benign when |
|---|---|---|---|
| ssh_bruteforce | Source IP, usernames tried, any later ssh_success | Block IP (`sudo ufw deny from IP`), disable password SSH, check `last` | SSH is not even installed / IP is your own device |
| local_auth_bruteforce | Which user/service, time — were you at the keyboard? | Lock screen, change password, check `sudo` log | You mistyped your password |
| privilege_change | Which account/group changed and by whom | Revert (`sudo deluser x`, `gpasswd -d`), review sudo log | You installed software that adds a group |
| port_scan | Source IP intel, ports probed, any accepted connection | Firewall the source; check listeners | Internet scanners (Shodan/Censys) against a public IP |
| blocklisted_ip / _domain | Which process, which feed, how much data | Kill the process, block the IP, scan the binary | Shared CDN/VPN IPs on noisy lists (low severity) |
| new_listener | Process, exe path, parent, bind address | Kill it, remove the binary, check persistence (cron, systemd --user, ~/.config/autostart) | You started a dev server or test |
| suspicious_port_outbound | Process and destination | Kill, block, investigate the binary | Admin tools to LAN devices |
| beaconing | Process, interval, destination owner | Kill, block, check persistence | Sync clients / updaters (low severity for big providers) |
| dga_like_domain | Which process resolved it; NXDOMAIN burst? | Find and remove the process | CDN hash-like hostnames |
| phishing_domain / phishing_analysis | Findings list (why), how you reached it | Don't enter credentials; if you did, change password + enable 2FA | Brand's own defensive domains |
| unusual_process_network | Exe in /tmp, /dev/shm or deleted | Kill, preserve the file for analysis, reboot-check persistence | Rare: some installers unpack to /tmp |
| bandwidth_spike | Which process was sending or receiving, and to which address (Network page) | Stop the process, block the destination, work out what data left | Backups, cloud sync, big downloads, video calls |
| persistence | Which file changed, its owner and content, and whether a package update explains it | Remove the entry, stop what it starts, look for how it got there | You installed or configured software |

Blind spots: Chrome DNS-over-HTTPS hides lookups from DNS capture; capture is off until `setup_capture.sh`; other users' processes show as "unknown"; traffic inside a VPN tunnel is seen per process but not per inner destination; no mail store = no inbox scanning. Feeds are offline (`feed_updates=false`) and age over time.
