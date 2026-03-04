# 🔐 SSH Brute-Force Detection with Splunk

> A home lab project simulating SSH credential attacks and building a real-time SIEM detection pipeline using Splunk, with automated log collection, threshold-based alerting, and active defense via fail2ban.

---

## 📌 Project Overview

This project demonstrates the full attack-detect-respond lifecycle for SSH brute-force attacks — a technique mapped to **MITRE ATT&CK T1110.001 (Password Guessing)**. It covers offensive simulation, log collection, SIEM detection, and defensive countermeasures.

---

## 🗺️ Lab Topology

```
┌─────────────────────────────────────────────────────┐
│           VirtualBox Host-Only Network               │
│                 192.168.56.0/24                      │
│                                                      │
│   ┌──────────────────┐    ┌──────────────────────┐  │
│   │   Kali Linux     │    │   Ubuntu Server 24.04 │  │
│   │   (Attacker)     │───▶│      (Target)         │  │
│   │  192.168.56.X    │    │   192.168.56.103       │  │
│   │                  │    │                        │  │
│   │  Tools:          │    │  Services:             │  │
│   │  - Hydra         │    │  - OpenSSH             │  │
│   │  - Metasploit    │    │  - fail2ban            │  │
│   │  - Nmap          │    │  - Splunk Forwarder    │  │
│   └──────────────────┘    └──────────┬─────────────┘  │
│                                      │ auth.log        │
│                                      ▼                 │
│                        ┌─────────────────────────┐    │
│                        │   Splunk Enterprise      │    │
│                        │   (Windows Host)         │    │
│                        │   192.168.56.1:8000      │    │
│                        │                          │    │
│                        │  - Dashboard             │    │
│                        │  - Alerts                │    │
│                        │  - SPL Queries           │    │
│                        └─────────────────────────┘    │
└─────────────────────────────────────────────────────┘
```

---

## 🛠️ Tools & Technologies

| Category | Tool | Purpose |
|---|---|---|
| Virtualization | VirtualBox | Lab environment |
| Attacker OS | Kali Linux | Attack platform |
| Target OS | Ubuntu Server 24.04 | SSH target |
| Recon | Nmap | Port scanning & service detection |
| Attack | Hydra | SSH brute-force |
| Attack | Metasploit (ssh_login) | Credential testing |
| Log Collection | Splunk Universal Forwarder | Ships auth.log to SIEM |
| SIEM | Splunk Enterprise | Detection & visualization |
| Defense | fail2ban | Automated IP banning |
| Log Source | /var/log/auth.log | SSH authentication events |

---

## 🔴 Phase 1: Reconnaissance

### Nmap Service Scan
```bash
nmap -sV -p 22 192.168.56.103
```

**Output:**
```
PORT   STATE SERVICE VERSION
22/tcp open  ssh     OpenSSH 8.9p1 Ubuntu
```

---

## 🔴 Phase 2: Attack Simulation

### Create Wordlists
```bash
cat > /tmp/users.txt << EOF
root
admin
testuser
ubuntu
vboxuser
EOF

cat > /tmp/passwords.txt << EOF
password
password123
admin
123456
letmein
welcome
qwerty
test123
EOF
```

### Launch Hydra Brute-Force
```bash
hydra -L /tmp/users.txt -P /tmp/passwords.txt ssh://192.168.56.103 -t 4 -V
```

### Metasploit Alternative
```bash
msfconsole
use auxiliary/scanner/ssh/ssh_login
set RHOSTS 192.168.56.103
set USER_FILE /tmp/users.txt
set PASS_FILE /tmp/passwords.txt
set VERBOSE true
run
```

**Result:** Valid credentials found — `testuser:password123`

---

## 🟡 Phase 3: Log Collection

### Splunk Universal Forwarder Setup (Ubuntu Target)
```bash
# Install forwarder
sudo dpkg -i splunkforwarder.deb

# Start and configure
sudo /opt/splunkforwarder/bin/splunk start --accept-license --answer-yes \
  --no-prompt --seed-passwd 'YourPassword'

# Point to Splunk indexer (Windows host)
sudo /opt/splunkforwarder/bin/splunk add forward-server 192.168.56.1:9997 \
  -auth 'admin:YourPassword'

# Monitor auth.log
sudo /opt/splunkforwarder/bin/splunk add monitor /var/log/auth.log \
  -index main -sourcetype linux_secure -auth 'admin:YourPassword'
```

### Sample auth.log Entries (During Attack)
```
Mar 04 12:45:01 ubuntu-target sshd[1234]: Failed password for testuser from 192.168.56.100 port 54321 ssh2
Mar 04 12:45:02 ubuntu-target sshd[1235]: Failed password for root from 192.168.56.100 port 54322 ssh2
Mar 04 12:45:03 ubuntu-target sshd[1236]: Accepted password for testuser from 192.168.56.100 port 54323 ssh2
```

---

## 🟢 Phase 4: Detection (Splunk SPL Queries)

### Query 1 — All Failed SSH Logins
```spl
index=main sourcetype=linux_secure "Failed password"
| table _time, host, src_ip, user
```

### Query 2 — Attack Timeline
```spl
index=main sourcetype=linux_secure "Failed password"
| timechart span=1m count as "Failed Logins per Minute"
```

### Query 3 — Top Attacking IPs
```spl
index=main sourcetype=linux_secure "Failed password"
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats count by src_ip
| sort -count
```

### Query 4 — Targeted Usernames
```spl
index=main sourcetype=linux_secure "Failed password"
| rex "for (?:invalid user )?(?<username>\S+) from"
| stats count by username
| sort -count
```

### Query 5 — Brute Force Threshold Alert (10+ failures)
```spl
index=main sourcetype=linux_secure "Failed password"
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats count as failures by src_ip
| where failures > 10
| eval alert="BRUTE FORCE DETECTED"
```

### Query 6 — Account Compromise Detection (Fail → Success)
```spl
index=main sourcetype=linux_secure
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| rex "for (?:invalid user )?(?<username>\S+) from"
| eval status=if(match(_raw,"Failed password"),"failure","success")
| stats count(eval(status="failure")) as failures,
        count(eval(status="success")) as successes by src_ip, username
| where failures > 3 AND successes > 0
| eval risk="COMPROMISED"
```

---

## 🟢 Phase 5: Splunk Dashboard

**Dashboard Name:** SSH Brute-Force Detection

| Panel | Visualization | Description |
|---|---|---|
| Total Attacks (Last Hour) | Single Value KPI | Count of failed logins |
| Attack Timeline | Line Chart | Failed logins per minute |
| Top Attacking IPs | Bar Chart | IPs ranked by attempt count |
| Targeted Usernames | Pie Chart | Most attacked accounts |
| Brute Force Alerts | Table | IPs exceeding threshold |
| Compromise Detection | Table | Accounts with fail+success |

### Alert Configuration
- **Trigger:** Any IP with 10+ failures in 5 minutes
- **Schedule:** Every 5 minutes
- **Action:** Log to Splunk index

---

## 🔵 Phase 6: Defense — fail2ban

### Installation & Configuration
```bash
sudo apt install fail2ban -y

sudo nano /etc/fail2ban/jail.local
```

```ini
[sshd]
enabled = true
port = ssh
maxretry = 5
findtime = 300
bantime = 3600
```

```bash
sudo systemctl restart fail2ban
```

### Verify Bans After Attack
```bash
sudo fail2ban-client status sshd
```

**Result:** Attacker IP (`192.168.56.X`) automatically banned after 5 failed attempts.

---

## 📊 MITRE ATT&CK Mapping

| ATT&CK ID | Technique | Description |
|---|---|---|
| T1110 | Brute Force | Attempting to gain access via credential guessing |
| T1110.001 | Password Guessing | Systematic password attempts against SSH |
| T1078 | Valid Accounts | Using discovered credentials to authenticate |
| T1021.004 | Remote Services: SSH | Lateral movement via SSH with valid credentials |

---

## 📁 Project Structure

```
ssh-bruteforce-detection/
│
├── README.md                    ← This file
├── wordlists/
│   ├── users.txt                ← Test usernames
│   └── passwords.txt            ← Test passwords
│
├── splunk-queries/
│   ├── failed_logins.spl        ← Base detection query
│   ├── attack_timeline.spl      ← Timeline visualization
│   ├── top_attackers.spl        ← IP ranking query
│   ├── targeted_users.spl       ← Username analysis
│   ├── brute_force_alert.spl    ← Threshold alert query
│   └── compromise_detection.spl ← Fail+success correlation
│
├── configs/
│   ├── fail2ban-jail.local      ← fail2ban configuration
│   └── splunk-inputs.conf       ← Forwarder config
│
└── screenshots/
    ├── 01-nmap-scan.png
    ├── 02-hydra-attack.png
    ├── 03-hydra-success.png
    ├── 04-auth-log-flood.png
    ├── 05-splunk-dashboard.png
    ├── 06-alert-config.png
    ├── 07-compromise-detection.png
    └── 08-fail2ban-ban.png
```

---

## 🔑 Key Takeaways

- SSH brute-force attacks generate high volumes of `Failed password` entries in `auth.log` that are easily detectable in a SIEM
- Threshold-based alerting (10+ failures from one IP in 5 minutes) catches brute-force patterns with low false positives
- Correlating failed + successful logins from the same IP is a strong indicator of credential compromise
- fail2ban provides automated active defense, banning attacking IPs after configurable thresholds
- Disabling password authentication entirely and enforcing SSH key-based auth eliminates this attack vector

---

## 🔒 Further Hardening (Next Steps)

```bash
# Disable password auth — enforce SSH keys only
sudo nano /etc/ssh/sshd_config
# Set: PasswordAuthentication no

# Change default SSH port
# Set: Port 2222

# Restrict SSH to specific users
# Set: AllowUsers vboxuser

sudo systemctl restart ssh
```

---

*📖 Read the full article on Medium: https://medium.com/@kimkuya/i-simulated-an-ssh-brute-force-attack-on-my-home-lab-then-caught-it-in-splunk-e4ed29a3524e

*Built as a cybersecurity portfolio project demonstrating SOC skills: attack simulation, log collection, SIEM detection, and incident response.*
