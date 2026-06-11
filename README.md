# Sri Ranga Sentinel — One-Click Installer

This repository hosts the public installation scripts for **Sri Ranga Sentinel**, a network monitoring and security platform.

> The application source code is maintained in a private repository. Only the installer scripts are distributed here.

---

## Quick Install

### Linux / macOS

```bash
curl -fsSL https://github.com/brightsun10/sri-ranga-installer/releases/latest/download/install.sh | bash
```

### Windows (PowerShell as Administrator)

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; irm https://github.com/brightsun10/sri-ranga-installer/releases/latest/download/install.ps1 | iex
```

---

## Wazuh Security Stack

To also install the Wazuh SIEM stack alongside Sri Ranga Sentinel:

### Linux / macOS

```bash
curl -fsSL https://github.com/brightsun10/sri-ranga-installer/releases/latest/download/install_wazuh.sh | sudo bash
```

### Windows (PowerShell as Administrator)

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; irm https://github.com/brightsun10/sri-ranga-installer/releases/latest/download/install_wazuh.ps1 | iex
```

#### Custom credentials (recommended for production)

**Linux / macOS:**
```bash
curl -fsSL https://github.com/brightsun10/sri-ranga-installer/releases/latest/download/install_wazuh.sh -o install_wazuh.sh
sudo DASHBOARD_ADMIN_PASS="YourStrongPassword" \
     WAZUH_API_PASS="YourApiPassword" \
     bash install_wazuh.sh
```

**Windows:**
```powershell
irm https://github.com/brightsun10/sri-ranga-installer/releases/latest/download/install_wazuh.ps1 -OutFile install_wazuh.ps1
powershell -ExecutionPolicy Bypass -File install_wazuh.ps1 `
  -DashboardAdminPass "YourStrongPassword" `
  -WazuhApiPass "YourApiPassword"
```

---

## Requirements

| Component | Minimum |
|---|---|
| OS | Ubuntu 20.04+, Debian 11+, CentOS 8+, macOS 12+, Windows 10/11 |
| RAM | 4 GB (8 GB recommended for Wazuh) |
| Disk | 20 GB free |
| Docker | Installed automatically if not present |

---

## What Gets Installed

- **Sri Ranga Net Mapper** — network discovery and monitoring dashboard
- **Docker Desktop** — container runtime (auto-installed if missing)
- **Wazuh Stack** *(optional)* — SIEM with indexer, manager, and dashboard

---

## After Installation

| Service | URL |
|---|---|
| Sri Ranga Dashboard | `http://localhost` |
| Wazuh Dashboard | `https://localhost` |
| Wazuh API | `https://localhost:55000` |

### Useful commands

```bash
# Sri Ranga
cd ~/sri-ranga-sentinel
docker compose down       # stop
docker compose up -d      # start
docker compose logs -f    # logs

# Wazuh (Linux)
wazuh-ctl start
wazuh-ctl stop
wazuh-ctl status
wazuh-ctl logs
```

---

## Releases

All installer versions are available under [Releases](https://github.com/brightsun10/sri-ranga-installer/releases).

The `latest` release always points to the most recent stable version.

---

## Support

For issues or questions, please contact the Sri Ranga Sentinel team.

> ⚠️ **Security notice:** Change all default passwords before exposing any service to the internet.
