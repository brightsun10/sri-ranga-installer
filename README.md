# Sri Ranga Net Mapper — Agent Installer

Three files, one install, any machine.

| File | Purpose |
|---|---|
| `install.py` | **Universal launcher** — works on Linux, macOS, Windows (Python 3.8+) |
| `srn_install.sh` | Native Bash installer for Linux / macOS |
| `srn_install.ps1` | Native PowerShell installer for Windows |

---

## Folder layout after install

```
<working directory>/
├── snmp_agent/                   ← SNMP agent files
│   ├── snmp_agent.py
│   ├── snmp_agent_ipmib_patch.py
│   ├── agent.conf                ← 0600 / ACL-restricted
│   └── venv-agent/               ← isolated Python venv
│
└── collector_agent/              ← Collector agent files
    ├── agent.py
    ├── collector.env             ← 0600 / ACL-restricted
    ├── shared/
    │   ├── scanning.py
    │   ├── snmp.py
    │   ├── syslog.py
    │   ├── traps.py
    │   └── topology.py
    └── venv-collector/           ← isolated Python venv
```

---

## Quick start

### Step 1 — Push your source files to GitHub

Your repo must expose these paths under one base URL (set `--github-repo`):

```
<repo>/snmp_agent.py
<repo>/snmp_agent_ipmib_patch.py
<repo>/collector/agent.py
<repo>/shared/scanning.py
<repo>/shared/snmp.py
<repo>/shared/syslog.py
<repo>/shared/traps.py
<repo>/shared/topology.py
```

### Step 2 — Register a collector on the SRN server

```bash
curl -X POST https://YOUR-SRN-SERVER/api/collectors \
  -H "Content-Type: application/json" \
  -d '{"name": "Site-A Collector", "site_id": "<site-uuid>"}'
# → returns { "collector_id": "...", "collector_key": "..." }
```

### Step 3 — Run the installer on the target machine

#### Linux / macOS (universal Python installer — recommended)

```bash
# Install both agents
sudo python3 install.py \
  --github-repo   "https://raw.githubusercontent.com/YOUR_ORG/YOUR_REPO/main" \
  --central-url   "http://192.168.31.59" \
  --collector-key "ix3PL8tIcEvB-VfeCci8VIDAEW8SQ8arRTCqTdVCzFU" \
  --collector-id  "f250646c-01b6-4b8e-bd9d-b1bf1f928817" \
  --site-id       "2dd340b7-f3d4-46f3-9e70-4c175ca65568" \
  --scan-range    "192.168.31.0/24" \
  --nms-host      "192.168.31.59"

# Install SNMP agent only
sudo python3 install.py --install-snmp --github-repo "..."

# Install collector only
sudo python3 install.py --install-collector --central-url "..." --github-repo "..."
```

#### Linux / macOS (native bash)

```bash
chmod +x srn_install.sh
sudo ./srn_install.sh \
  --github-repo   "https://raw.githubusercontent.com/YOUR_ORG/YOUR_REPO/main" \
  --central-url   "http://192.168.31.59" \
  --collector-key "..." \
  --collector-id  "..." \
  --site-id       "..." \
  --scan-range    "192.168.31.0/24"
```

#### Windows (PowerShell — run as Administrator)

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\srn_install.ps1 `
  -GithubRepo   "https://raw.githubusercontent.com/YOUR_ORG/YOUR_REPO/main" `
  -CentralUrl   "http://192.168.31.59" `
  -CollectorKey "..." `
  -CollectorId  "..." `
  -SiteId       "..." `
  -ScanRange    "192.168.31.0/24" `
  -NmsHost      "192.168.31.59"
```

---

## Options reference

| Flag | Default | Description |
|---|---|---|
| `--central-url` | *(required for collector)* | SRN server base URL |
| `--collector-key` | *(auto-generated placeholder)* | API key from `POST /api/collectors` |
| `--collector-id` | *(auto-generated UUID)* | Collector UUID |
| `--site-id` | *(auto-generated UUID)* | Site UUID |
| `--scan-range` | *(auto-detected /24)* | CIDR to scan |
| `--snmp-user` | `srnagent` | SNMPv3 username |
| `--nms-host` | `127.0.0.1` | SRN server IP for SNMP traps |
| `--nms-trap-port` | `1620` | Trap receiver port on SRN server |
| `--github-repo` | *(placeholder URL)* | Raw GitHub base URL for source files |
| `--install-snmp` | both | Install SNMP agent only |
| `--install-collector` | both | Install Collector agent only |
| `--no-service` | false | Skip systemd/launchd/Windows service |
| `--uninstall` | false | Remove agents + services + dirs |

---

## Service management

### Linux (systemd)

```bash
# SNMP agent
systemctl status  srn-agent
systemctl stop    srn-agent
systemctl start   srn-agent
journalctl -u srn-agent -f

# Collector
systemctl status  srn-collector
systemctl stop    srn-collector
systemctl start   srn-collector
journalctl -u srn-collector -f
```

### macOS (launchd)

```bash
launchctl list | grep srn
launchctl stop  com.srn.agent
launchctl start com.srn.agent
tail -f /var/log/srn-agent.log
```

### Windows (sc / PowerShell)

```powershell
Get-Service SrnSnmpAgent, SrnCollectorAgent
Stop-Service  SrnSnmpAgent
Start-Service SrnSnmpAgent
# Logs: Event Viewer → Windows Logs → Application (source: SrnSnmpAgent)
```

---

## Configuration files

### SNMP Agent — `snmp_agent/agent.conf`

```ini
SRN_BIND_IP=0.0.0.0
SRN_SNMP_PORT=161
SRN_SNMP_V3_USER=srnagent
SRN_SNMP_V3_AUTH_KEY=<generated>
SRN_SNMP_V3_PRIV_KEY=<generated>
SRN_SNMP_V3_AUTH_PROTO=SHA
SRN_SNMP_V3_PRIV_PROTO=AES128
SRN_ALLOW_V2C=true
SRN_V2C_COMMUNITY=<generated>
SRN_ALLOWED_MANAGERS=192.168.31.0/24    # ← restrict in production!
SRN_NMS_HOST=<srn-server-ip>
SRN_NMS_TRAP_PORT=1620
SRN_LOG_LEVEL=INFO
SRN_POLL_INTERVAL=10
```

### Collector Agent — `collector_agent/collector.env`

```ini
SRN_CENTRAL_URL=http://192.168.31.59
SRN_COLLECTOR_KEY=<key>
SRN_COLLECTOR_ID=<uuid>
SRN_SITE_ID=<uuid>
SRN_SCAN_RANGE=192.168.31.0/24
SRN_SCAN_INTERVAL=300
SRN_HEARTBEAT_INTERVAL=60
SRN_SNMP_COMMUNITY=public
SRN_SNMP_ENABLED=true
SRN_SYSLOG_ENABLED=true
SRN_TRAPS_ENABLED=true
SYSLOG_PORT=5514
SNMP_TRAP_PORT=1620
SRN_LOG_LEVEL=INFO
```

---

## OWASP hardening summary

| Control | Measure |
|---|---|
| A01 Broken Access Control | Config files chmod 600; install dirs chmod 750; systemd `NoNewPrivileges` + `ProtectSystem` |
| A02 Cryptographic Failures | Keys generated via `secrets.token_urlsafe()` / `RNGCryptoServiceProvider`; SNMPv3 SHA + AES128; never logged |
| A03 Injection | All CLI inputs validated by regex/ipaddress before use; no `eval` or `shell=True` |
| A04 Insecure Design | Services run as non-root user; venv isolation; `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` |
| A05 Security Misconfiguration | Randomised community string; v2c opt-in; `ALLOWED_MANAGERS` warning when empty |
| A06 Vulnerable Components | Pinned exact versions (`pysnmp==4.4.12`); isolated venv per agent |
| A07 Authentication Failures | SNMPv3 authPriv default; community secret not "public" |
| A09 Logging Failures | Structured JSON logs; credentials redacted in log output |
| A10 SSRF | Agents never make unexpected outbound calls; URL validated before download |

---

## Uninstall

```bash
# Linux / macOS / Windows (Python)
sudo python3 install.py --uninstall

# Linux / macOS (bash)
sudo ./srn_install.sh --uninstall

# Windows (PowerShell)
.\srn_install.ps1 -Uninstall
```

Removes services, unit files, and both install directories.
