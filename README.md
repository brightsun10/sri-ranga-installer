# Sri Ranga Net Mapper — Agent Installer

Three installer files, one zip source, any machine.

| File | Platform | When to use |
|---|---|---|
| `install.py` | **Linux / macOS / Windows** | Universal — only needs Python 3.8+ stdlib |
| `srs_install.sh` | Linux / macOS | Native Bash — no Python needed at install time |
| `srs_install.ps1` | Windows | Native PowerShell 5.1+ — run elevated |

All three download the **same** `sra.zip` from:
```
https://github.com/brightsun10/sri-ranga-installer/releases/latest/download/sra.zip
```

---

## Zip layout (what gets extracted)

```
sra.zip
├── collector_agent/
│   ├── collector/
│   │   └── agent.py
│   └── shared/
│       ├── __init__.py
│       ├── scanning.py
│       ├── snmp.py
│       ├── syslog.py
│       ├── topology.py
│       └── traps.py
└── snmp_agent/
    ├── snmp_agent.py
    └── snmp_agent_ipmib_patch.py
```

## Installed layout (on disk after install)

```
<working directory>/
├── snmp_agent/
│   ├── snmp_agent.py
│   ├── snmp_agent_ipmib_patch.py
│   ├── agent.conf              ← chmod 600 / ACL-restricted
│   └── venv-agent/             ← isolated Python venv
│
└── collector_agent/
    ├── collector/
    │   ├── agent.py
    │   └── collector.env       ← chmod 600 / ACL-restricted
    ├── shared/
    │   ├── __init__.py
    │   ├── scanning.py
    │   ├── snmp.py
    │   ├── syslog.py
    │   ├── topology.py
    │   └── traps.py
    └── venv-collector/         ← isolated Python venv
```

> **Why `collector.env` lives inside `collector/`?**
> `agent.py` reads its env file as `Path(__file__).parent / "collector.env"`.
> Since `__file__` resolves to `collector_agent/collector/agent.py`,
> the env file must sit at `collector_agent/collector/collector.env`.

---

## Prerequisites

| Requirement | Linux | macOS | Windows |
|---|---|---|---|
| Python 3.8+ | `sudo apt install python3` | pre-installed / `brew install python` | [python.org](https://python.org) ✔ "Add to PATH" |
| pip | included with Python 3 | included | included |
| unzip | `sudo apt install unzip` | pre-installed | not needed (PowerShell built-in) |
| nmap (optional, improves scanning) | `sudo apt install nmap` | `brew install nmap` | [nmap.org](https://nmap.org) |

---

## Step 1 — Register a collector on the SRS server

Before installing the collector on a remote machine, create a record on the SRS server:

```bash
curl -X POST http://YOUR_SRS_SERVER/api/collectors \
  -H "Content-Type: application/json" \
  -d '{"name": "Office-Branch", "site_id": "<site-uuid>"}'
# Response: { "collector_id": "...", "collector_key": "..." }
```

Copy the `collector_id` and `collector_key` — pass them to the installer below.

---

## Step 2 — Run the installer

### Linux / macOS — Universal Python (recommended)

```bash
# Install both agents
sudo python3 install.py \
  --central-url   "http://192.168.31.59" \
  --collector-key "ix3PL8tIcEvB-VfeCci8VIDAEW8SQ8arRTCqTdVCzFU" \
  --collector-id  "f250646c-01b6-4b8e-bd9d-b1bf1f928817" \
  --site-id       "2dd340b7-f3d4-46f3-9e70-4c175ca65568" \
  --scan-range    "192.168.31.0/24" \
  --nms-host      "192.168.31.59"

# SNMP agent only
sudo python3 install.py --install-snmp

# Collector only
sudo python3 install.py --install-collector \
  --central-url "http://192.168.31.59" \
  --collector-key "..." --collector-id "..." --site-id "..."

# Uninstall everything
sudo python3 install.py --uninstall
```

### Linux / macOS — Native Bash

```bash
chmod +x srs_install.sh

# Install both agents
sudo ./srs_install.sh \
  --central-url   "http://192.168.31.59" \
  --collector-key "ix3PL8tIcEvB-VfeCci8VIDAEW8SQ8arRTCqTdVCzFU" \
  --collector-id  "f250646c-01b6-4b8e-bd9d-b1bf1f928817" \
  --site-id       "2dd340b7-f3d4-46f3-9e70-4c175ca65568" \
  --scan-range    "192.168.31.0/24" \
  --nms-host      "192.168.31.59"

# SNMP only
sudo ./srs_install.sh --install-snmp

# Collector only
sudo ./srs_install.sh --install-collector --central-url "http://192.168.31.59" \
  --collector-key "..." --collector-id "..." --site-id "..."

# Override the zip URL (e.g. a specific release tag)
sudo ./srs_install.sh \
  --repo-zip "https://github.com/brightsun10/sri-ranga-installer/releases/download/v1.2/sra.zip" \
  --central-url "http://192.168.31.59"

# Uninstall
sudo ./srs_install.sh --uninstall
```

### Windows — PowerShell (run as Administrator)

```powershell
# Allow script execution for this session
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

# Install both agents
.\srs_install.ps1 `
  -CentralUrl   "http://192.168.31.59" `
  -CollectorKey "ix3PL8tIcEvB-VfeCci8VIDAEW8SQ8arRTCqTdVCzFU" `
  -CollectorId  "f250646c-01b6-4b8e-bd9d-b1bf1f928817" `
  -SiteId       "2dd340b7-f3d4-46f3-9e70-4c175ca65568" `
  -ScanRange    "192.168.31.0/24" `
  -NmsHost      "192.168.31.59"

# SNMP agent only
.\srs_install.ps1 -InstallSnmp

# Collector only
.\srs_install.ps1 -InstallCollector `
  -CentralUrl "http://192.168.31.59" `
  -CollectorKey "..." -CollectorId "..." -SiteId "..."

# Override the zip URL
.\srs_install.ps1 -RepoZip "https://github.com/brightsun10/sri-ranga-installer/releases/download/v1.2/sra.zip" `
  -CentralUrl "http://192.168.31.59"

# Skip service registration (run manually)
.\srs_install.ps1 -NoService

# Uninstall
.\srs_install.ps1 -Uninstall
```

---

## All options

| Flag (bash/python) | Flag (PowerShell) | Default | Description |
|---|---|---|---|
| `--central-url URL` | `-CentralUrl` | *(empty)* | SRS server URL — required for collector |
| `--collector-key KEY` | `-CollectorKey` | *(auto-generated placeholder)* | API key from `POST /api/collectors` |
| `--collector-id UUID` | `-CollectorId` | *(auto-generated)* | Collector UUID |
| `--site-id UUID` | `-SiteId` | *(auto-generated)* | Site UUID |
| `--scan-range CIDR` | `-ScanRange` | *(auto-detected /24)* | Network range to scan |
| `--snmp-user USER` | `-SnmpUser` | `srsagent` | SNMPv3 username |
| `--nms-host IP` | `-NmsHost` | `127.0.0.1` | SRS server IP for SNMP traps |
| `--nms-trap-port PORT` | `-NmsTrapPort` | `1620` | Trap receiver port |
| `--repo-zip URL` | `-RepoZip` | *(GitHub releases URL)* | Override the sra.zip download URL |
| `--install-snmp` | `-InstallSnmp` | *(both)* | SNMP agent only |
| `--install-collector` | `-InstallCollector` | *(both)* | Collector only |
| `--no-service` | `-NoService` | false | Skip service registration |
| `--uninstall` | `-Uninstall` | false | Remove agents + services |

---

## Configuration files

### SNMP Agent — `snmp_agent/agent.conf`

Created automatically with generated keys. Edit to customise:

```ini
SRS_BIND_IP=0.0.0.0
SRS_SNMP_PORT=161
SRS_SNMP_V3_USER=srsagent
SRS_SNMP_V3_AUTH_KEY=<auto-generated>       # ← register in SRS
SRS_SNMP_V3_PRIV_KEY=<auto-generated>       # ← register in SRS
SRS_SNMP_V3_AUTH_PROTO=SHA
SRS_SNMP_V3_PRIV_PROTO=AES128
SRS_ALLOW_V2C=true
SRS_V2C_COMMUNITY=<auto-generated>
SRS_ALLOWED_MANAGERS=                        # ← SET THIS in production!
SRS_NMS_HOST=192.168.31.59
SRS_NMS_TRAP_PORT=1620
SRS_LOG_LEVEL=INFO
SRS_POLL_INTERVAL=10
```

**Important:** After install, set `SRS_ALLOWED_MANAGERS` to your SRS server's IP/CIDR:
```ini
SRS_ALLOWED_MANAGERS=192.168.31.0/24
```

### Collector Agent — `collector_agent/collector/collector.env`

```ini
SRS_CENTRAL_URL=http://192.168.31.59
SRS_COLLECTOR_KEY=<key from POST /api/collectors>
SRS_COLLECTOR_ID=<uuid>
SRS_SITE_ID=<uuid>
SRS_SCAN_RANGE=192.168.31.0/24
SRS_SCAN_INTERVAL=300
SRS_HEARTBEAT_INTERVAL=60
SRS_SNMP_COMMUNITY=public
SRS_SNMP_VERSION=v2c
SRS_SNMP_ENABLED=true
SRS_SYSLOG_ENABLED=true
SRS_TRAPS_ENABLED=true
SYSLOG_PORT=5514
SNMP_TRAP_PORT=1620
SRS_LOG_LEVEL=INFO
SRS_RETRY_QUEUE_MAX=1000
```

---

## Service management

### Linux (systemd)

```bash
# SNMP agent
systemctl status  srs-agent
systemctl stop    srs-agent
systemctl start   srs-agent
systemctl restart srs-agent
journalctl -u srs-agent -f          # live logs
journalctl -u srs-agent -n 100      # last 100 lines

# Collector
systemctl status  srs-collector
systemctl stop    srs-collector
systemctl start   srs-collector
journalctl -u srs-collector -f
```

### macOS (launchd)

```bash
# SNMP agent
launchctl list | grep com.srs
launchctl stop  com.srs.agent
launchctl start com.srs.agent
tail -f /var/log/srs-agent.log

# Collector
launchctl stop  com.srs.collector
launchctl start com.srs.collector
tail -f /var/log/srs-collector.log
```

### Windows (sc.exe / PowerShell)

```powershell
# Status
sc.exe query SrsSnmpAgent
sc.exe query SrsCollectorAgent

# Stop / Start
sc.exe stop  SrsSnmpAgent
sc.exe start SrsSnmpAgent
sc.exe stop  SrsCollectorAgent
sc.exe start SrsCollectorAgent

# Logs: Event Viewer → Windows Logs → Application
# Filter by source: SrsSnmpAgent or SrsCollectorAgent
```

---

## Manual run (without service registration)

### Linux / macOS

```bash
# SNMP agent
export SRS_CONFIG=./snmp_agent/agent.conf
cd snmp_agent
./venv-agent/bin/python snmp_agent.py --run

# Collector
cd collector_agent/collector
../venv-collector/bin/python agent.py
```

### Windows

```powershell
# SNMP agent
$env:SRS_CONFIG = ".\snmp_agent\agent.conf"
cd snmp_agent
.\venv-agent\Scripts\python.exe snmp_agent.py --run

# Collector
cd collector_agent\collector
..\..\collector_agent\venv-collector\Scripts\python.exe agent.py
```

---

## Diagnostics

### SNMP agent self-test

```bash
cd snmp_agent
./venv-agent/bin/python snmp_agent.py --diagnose
# Prints all OID values — verify CPU, memory, uptime are non-zero
```

### Test SNMP from the SRS server

```bash
# SNMPv2c
snmpwalk -v2c -c <community> <agent-ip> 1.3.6.1.4.1.99999.1

# SNMPv3
snmpwalk -v3 -l authPriv -u srsagent \
  -a SHA -A <auth-key> -x AES -X <priv-key> \
  <agent-ip> 1.3.6.1.4.1.99999.1
```

### Collector heartbeat check

On the SRS server, confirm the collector is registering:
```bash
# Check collector last-seen in SRS DB
psql -U srs -c "SELECT id, name, last_seen FROM collectors ORDER BY last_seen DESC LIMIT 5;"
```

---

## Updating

To update to a new release, simply re-run the installer. It will:
1. Download the latest `sra.zip` from GitHub Releases
2. Overwrite source files in place
3. Restart the services

```bash
# Linux / macOS
sudo python3 install.py --central-url "http://192.168.31.59"

# Windows (PowerShell, elevated)
.\srs_install.ps1 -CentralUrl "http://192.168.31.59"
```

Existing `agent.conf` and `collector.env` are **not overwritten** — your credentials and settings are preserved.

> To force-overwrite config files, run `--uninstall` first, then reinstall.

---

## Uninstall

```bash
# Linux / macOS
sudo python3 install.py --uninstall
# or
sudo ./srs_install.sh --uninstall

# Windows (PowerShell, elevated)
.\srs_install.ps1 -Uninstall
```

Removes:
- Both install directories (`snmp_agent/`, `collector_agent/`)
- systemd units / launchd plists / Windows services
- Does **not** remove `/etc/srs-agent/agent.conf` (your credentials are preserved)

---

## OWASP hardening summary

| Control | Measure applied |
|---|---|
| **A01** Broken Access Control | `chmod 750` on dirs; `chmod 600` on secrets; `icacls` ACL on Windows; systemd `NoNewPrivileges` + `ProtectSystem=full` |
| **A02** Cryptographic Failures | Keys via `secrets.token_urlsafe()` / `RNGCryptoServiceProvider`; SNMPv3 SHA+AES128 by default; secrets stored 0600; never logged |
| **A03** Injection | All CLI inputs validated by regex / `ipaddress` module before any use; no `eval`, no `shell=True`, no string interpolation into shell commands |
| **A04** Insecure Design | Services run as the invoking user (not root); isolated venv per agent; `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` only |
| **A05** Security Misconfiguration | Randomised v2c community string; `SRS_ALLOWED_MANAGERS` warning when empty; pinned exact dep versions |
| **A06** Vulnerable Components | `pysnmp==4.4.12` pinned; isolated venv prevents system-package conflicts |
| **A07** Authentication Failures | SNMPv3 authPriv default; community string is random hex, not "public" |
| **A09** Logging Failures | Structured JSON logs from agents; installer never prints secrets to log files |
| **A10** SSRF | Download URL validated before fetch; GitHub URL forced to HTTPS; agents make no unexpected outbound calls |
