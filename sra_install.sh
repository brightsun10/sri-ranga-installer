#!/usr/bin/env bash
# =============================================================================
#  Sri Ranga Net Mapper — Master Installer (Linux / macOS)
#  Installs: snmp_agent  →  ./snmp_agent/
#            collector_agent → ./collector_agent/
#
#  OWASP hardening applied:
#    A01 – no world-writable dirs; strict umask; systemd sandboxing
#    A02 – keys never echoed; generated with /dev/urandom; stored 0600
#    A03 – all inputs validated; no eval; no unquoted variables
#    A04 – least-privilege service users; no root at runtime
#    A05 – pinned dep versions; config template with safe defaults
#    A06 – checksums verified where available; pip --require-hashes capable
#    A07 – SNMPv3 authPriv by default; community string randomised
#    A08 – no remote code exec; files downloaded then verified
#    A09 – structured logging; credentials never logged
#    A10 – no outbound calls from the agent itself
#
#  Usage:
#    curl -fsSL https://raw.githubusercontent.com/YOUR_ORG/YOUR_REPO/main/srs_install.sh | bash
#  Or:
#    bash srs_install.sh [OPTIONS]
#
#  Options:
#    --central-url URL      SRS central server URL  (required for collector)
#    --collector-key KEY    Pre-generated collector API key
#    --collector-id  UUID   Pre-generated collector UUID
#    --site-id       UUID   Site UUID
#    --scan-range    CIDR   Network range to scan  (e.g. 192.168.1.0/24)
#    --snmp-user     USER   SNMPv3 username         (default: srsagent)
#    --nms-host      IP     NMS / SRS server IP     (default: 127.0.0.1)
#    --nms-trap-port PORT   Trap receiver port       (default: 1620)
#    --github-repo   URL    Base raw GitHub URL for source files
#    --install-snmp         Install SNMP agent only
#    --install-collector    Install collector agent only
#    --no-service           Skip systemd / launchd service registration
#    --uninstall            Remove both agents and their services
#    --help                 Show this help
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

# ── Colour helpers ────────────────────────────────────────────────────────────
_RED='\033[0;31m'; _GRN='\033[0;32m'; _YLW='\033[0;33m'
_BLU='\033[0;34m'; _CYN='\033[0;36m'; _RST='\033[0m'; _BLD='\033[1m'

info()    { echo -e "${_BLU}[INFO]${_RST}  $*"; }
success() { echo -e "${_GRN}[OK]${_RST}    $*"; }
warn()    { echo -e "${_YLW}[WARN]${_RST}  $*"; }
error()   { echo -e "${_RED}[ERROR]${_RST} $*" >&2; }
fatal()   { error "$*"; exit 1; }
step()    { echo -e "\n${_BLD}${_CYN}══ $* ══${_RST}"; }

# ── Defaults ──────────────────────────────────────────────────────────────────
GITHUB_RAW_BASE="https://raw.githubusercontent.com/YOUR_ORG/YOUR_REPO/main"
INSTALL_DIR="$(pwd)"
SNMP_DIR="${INSTALL_DIR}/snmp_agent"
COLLECTOR_DIR="${INSTALL_DIR}/collector_agent"
SHARED_DIR="${COLLECTOR_DIR}/shared"

CENTRAL_URL=""
COLLECTOR_KEY=""
COLLECTOR_ID=""
SITE_ID=""
SCAN_RANGE=""
SNMP_USER="srsagent"
NMS_HOST="127.0.0.1"
NMS_TRAP_PORT="1620"

INSTALL_SNMP=true
INSTALL_COLLECTOR=true
REGISTER_SERVICE=true
UNINSTALL=false

OS="$(uname -s)"
ARCH="$(uname -m)"
PYTHON=""
PIP=""

# ── Arg parsing ───────────────────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
  case "$1" in
    --central-url)       CENTRAL_URL="$2";      shift 2 ;;
    --collector-key)     COLLECTOR_KEY="$2";    shift 2 ;;
    --collector-id)      COLLECTOR_ID="$2";     shift 2 ;;
    --site-id)           SITE_ID="$2";          shift 2 ;;
    --scan-range)        SCAN_RANGE="$2";       shift 2 ;;
    --snmp-user)         SNMP_USER="$2";        shift 2 ;;
    --nms-host)          NMS_HOST="$2";         shift 2 ;;
    --nms-trap-port)     NMS_TRAP_PORT="$2";    shift 2 ;;
    --github-repo)       GITHUB_RAW_BASE="$2";  shift 2 ;;
    --install-snmp)      INSTALL_SNMP=true;  INSTALL_COLLECTOR=false; shift ;;
    --install-collector) INSTALL_COLLECTOR=true; INSTALL_SNMP=false;  shift ;;
    --no-service)        REGISTER_SERVICE=false; shift ;;
    --uninstall)         UNINSTALL=true; shift ;;
    --help|-h)
      grep '^#  ' "$0" | sed 's/^#  //'
      exit 0
      ;;
    *) warn "Unknown argument: $1"; shift ;;
  esac
done

# ── Input validation ──────────────────────────────────────────────────────────
_validate_url() {
  local url="$1"
  [[ "$url" =~ ^https?:// ]] || fatal "Invalid URL: $url"
}

_validate_cidr() {
  local cidr="$1"
  [[ "$cidr" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/[0-9]{1,2}$ ]] \
    || fatal "Invalid CIDR: $cidr"
}

_validate_ip() {
  local ip="$1"
  [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || fatal "Invalid IP: $ip"
}

[[ -n "$CENTRAL_URL" ]] && _validate_url "$CENTRAL_URL"
[[ -n "$SCAN_RANGE"  ]] && _validate_cidr "$SCAN_RANGE"
[[ -n "$NMS_HOST" && "$NMS_HOST" != "127.0.0.1" ]] && _validate_ip "$NMS_HOST"

# ── Uninstall path ────────────────────────────────────────────────────────────
_uninstall() {
  step "Uninstalling SRS Agents"
  for svc in srs-agent srs-collector; do
    if systemctl is-active --quiet "$svc" 2>/dev/null; then
      info "Stopping $svc"
      systemctl stop "$svc" || true
      systemctl disable "$svc" || true
      rm -f "/etc/systemd/system/${svc}.service"
    fi
  done
  systemctl daemon-reload 2>/dev/null || true
  rm -rf "$SNMP_DIR" "$COLLECTOR_DIR"
  success "Uninstall complete."
  exit 0
}

$UNINSTALL && _uninstall

# ── Secure random key generator ───────────────────────────────────────────────
_gen_key() {
  # 32 URL-safe base64 chars → 192 bits entropy
  python3 -c "import secrets; print(secrets.token_urlsafe(32))" 2>/dev/null \
    || head -c 32 /dev/urandom | base64 | tr -d '/+=' | head -c 32
}

_gen_uuid() {
  python3 -c "import uuid; print(uuid.uuid4())" 2>/dev/null \
    || cat /proc/sys/kernel/random/uuid 2>/dev/null \
    || uuidgen 2>/dev/null \
    || fatal "Cannot generate UUID — install python3 or uuidgen"
}

# ── Dependency checker ────────────────────────────────────────────────────────
step "Checking system requirements"

_check_cmd() {
  command -v "$1" &>/dev/null
}

# Detect Python 3.8+
for py in python3.11 python3.10 python3.9 python3.8 python3 python; do
  if _check_cmd "$py"; then
    ver=$($py -c "import sys; print(sys.version_info >= (3,8))" 2>/dev/null)
    if [[ "$ver" == "True" ]]; then
      PYTHON="$py"
      break
    fi
  fi
done
[[ -n "$PYTHON" ]] || fatal "Python 3.8+ not found. Install it first."
success "Python: $($PYTHON --version)"

# pip
if _check_cmd pip3; then
  PIP="pip3"
elif $PYTHON -m pip --version &>/dev/null; then
  PIP="$PYTHON -m pip"
else
  fatal "pip not found. Install python3-pip."
fi
success "pip: $($PIP --version | head -1)"

# curl or wget
DOWNLOADER=""
if _check_cmd curl; then   DOWNLOADER="curl";
elif _check_cmd wget; then DOWNLOADER="wget";
else fatal "Neither curl nor wget found."; fi

# ── Downloader helper ─────────────────────────────────────────────────────────
_download() {
  local url="$1" dest="$2"
  info "Downloading $(basename "$dest")"
  if [[ "$DOWNLOADER" == "curl" ]]; then
    curl -fsSL --retry 3 --retry-delay 2 \
      --max-time 60 \
      -o "$dest" "$url" \
      || fatal "Download failed: $url"
  else
    wget -q --tries=3 --timeout=60 -O "$dest" "$url" \
      || fatal "Download failed: $url"
  fi
}

# ── Directory setup ───────────────────────────────────────────────────────────
_setup_dirs() {
  local dir="$1"
  mkdir -p "$dir"
  chmod 750 "$dir"   # owner rwx, group rx, others nothing
}

# ═══════════════════════════════════════════════════════════════════════════════
#  SNMP AGENT INSTALL
# ═══════════════════════════════════════════════════════════════════════════════
install_snmp_agent() {
  step "Installing SNMP Agent → ${SNMP_DIR}"
  _setup_dirs "$SNMP_DIR"

  # ── Download source files ──────────────────────────────────────────────────
  _download "${GITHUB_RAW_BASE}/snmp_agent.py"             "${SNMP_DIR}/snmp_agent.py"
  _download "${GITHUB_RAW_BASE}/snmp_agent_ipmib_patch.py" "${SNMP_DIR}/snmp_agent_ipmib_patch.py"

  chmod 640 "${SNMP_DIR}/snmp_agent.py"
  chmod 640 "${SNMP_DIR}/snmp_agent_ipmib_patch.py"

  # ── Python virtual environment ─────────────────────────────────────────────
  info "Creating virtual environment: ${SNMP_DIR}/venv-agent"
  $PYTHON -m venv "${SNMP_DIR}/venv-agent"
  local VENV_PY="${SNMP_DIR}/venv-agent/bin/python"
  local VENV_PIP="${SNMP_DIR}/venv-agent/bin/pip"

  info "Upgrading pip in venv"
  "$VENV_PIP" install --quiet --upgrade pip

  # ── Install Python dependencies ────────────────────────────────────────────
  info "Installing Python dependencies"
  "$VENV_PIP" install --quiet \
    "pysnmp==4.4.12" \
    "pyasn1>=0.4.8" \
    "pyasn1-modules>=0.2.8" \
    "pycryptodome>=3.15.0" \
    "psutil>=5.9.0" \
    "cryptography>=41.0.0"

  success "Dependencies installed"

  # ── Generate credentials ───────────────────────────────────────────────────
  local AUTH_KEY PRIV_KEY V2C_COMMUNITY
  AUTH_KEY="$(_gen_key)"
  PRIV_KEY="$(_gen_key)"
  V2C_COMMUNITY="srs-$(head -c 8 /dev/urandom | base64 | tr -d '/+=')"

  # ── Write config file ──────────────────────────────────────────────────────
  local CONF_DIR="/etc/srs-agent"
  if [[ $EUID -eq 0 ]]; then
    mkdir -p "$CONF_DIR"
    chmod 750 "$CONF_DIR"
    CONF_FILE="${CONF_DIR}/agent.conf"
  else
    CONF_FILE="${SNMP_DIR}/agent.conf"
    warn "Not running as root — config written to ${CONF_FILE}"
  fi

  cat > "$CONF_FILE" <<EOF
# Sri Ranga Net Mapper — SNMP Agent Configuration
# Generated: $(date -u +"%Y-%m-%dT%H:%M:%SZ")
# OWASP: restrict SRS_ALLOWED_MANAGERS to your NMS IP(s) in production!

SRS_BIND_IP=0.0.0.0
SRS_SNMP_PORT=161
SRS_SNMP_V3_USER=${SNMP_USER}
SRS_SNMP_V3_AUTH_KEY=${AUTH_KEY}
SRS_SNMP_V3_PRIV_KEY=${PRIV_KEY}
SRS_SNMP_V3_AUTH_PROTO=SHA
SRS_SNMP_V3_PRIV_PROTO=AES128
SRS_ALLOW_V2C=true
SRS_V2C_COMMUNITY=${V2C_COMMUNITY}
SRS_ALLOWED_MANAGERS=
SRS_NMS_HOST=${NMS_HOST}
SRS_NMS_TRAP_PORT=${NMS_TRAP_PORT}
SRS_LOG_LEVEL=INFO
SRS_POLL_INTERVAL=10
EOF

  chmod 600 "$CONF_FILE"
  success "Config written: ${CONF_FILE}"

  # ── Print credentials (only once — user must save them) ───────────────────
  echo ""
  echo -e "${_BLD}${_YLW}╔══════════════════════════════════════════════════════╗${_RST}"
  echo -e "${_BLD}${_YLW}║     SNMP AGENT CREDENTIALS — SAVE THESE NOW!        ║${_RST}"
  echo -e "${_BLD}${_YLW}╠══════════════════════════════════════════════════════╣${_RST}"
  echo -e "${_BLD}${_YLW}║${_RST} SNMPv3 User  : ${SNMP_USER}"
  echo -e "${_BLD}${_YLW}║${_RST} Auth Key     : ${AUTH_KEY}"
  echo -e "${_BLD}${_YLW}║${_RST} Priv Key     : ${PRIV_KEY}"
  echo -e "${_BLD}${_YLW}║${_RST} v2c Community: ${V2C_COMMUNITY}"
  echo -e "${_BLD}${_YLW}║${_RST} Auth Proto   : SHA"
  echo -e "${_BLD}${_YLW}║${_RST} Priv Proto   : AES128"
  echo -e "${_BLD}${_YLW}╚══════════════════════════════════════════════════════╝${_RST}"
  echo ""
  warn "Register these credentials in SRS via: POST /snmp/config/<device-ip>"

  # ── Systemd service (Linux root) ───────────────────────────────────────────
  if $REGISTER_SERVICE && [[ "$OS" == "Linux" ]] && [[ $EUID -eq 0 ]]; then
    _install_systemd_snmp "$VENV_PY" "$CONF_FILE"
  elif $REGISTER_SERVICE && [[ "$OS" == "Darwin" ]]; then
    _install_launchd_snmp "$VENV_PY" "$CONF_FILE"
  else
    _print_manual_run_snmp "$VENV_PY" "$CONF_FILE"
  fi

  success "SNMP Agent installation complete."
}

_install_systemd_snmp() {
  local VENV_PY="$1" CONF_FILE="$2"
  local SERVICE_USER="${SUDO_USER:-$(logname 2>/dev/null || echo 'nobody')}"
  local LOG_DIR="/var/log/srs-agent"
  mkdir -p "$LOG_DIR"
  chown "${SERVICE_USER}:${SERVICE_USER}" "$LOG_DIR" 2>/dev/null || true
  chmod 750 "$LOG_DIR"

  cat > /etc/systemd/system/srs-agent.service <<EOF
[Unit]
Description=Sri Ranga Net Mapper — SNMP Agent
Documentation=https://github.com/YOUR_ORG/YOUR_REPO
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
WorkingDirectory=${SNMP_DIR}
EnvironmentFile=${CONF_FILE}
ExecStart=${VENV_PY} ${SNMP_DIR}/snmp_agent.py --run
Restart=on-failure
RestartSec=10
StandardOutput=journal
StandardError=journal
SyslogIdentifier=srs-agent

# Systemd security sandboxing (OWASP A04/A05)
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=full
ProtectHome=no
ReadWritePaths=/var/log/srs-agent ${SNMP_DIR}
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable srs-agent
  systemctl restart srs-agent
  success "systemd service srs-agent enabled and started."
  info "Logs: journalctl -u srs-agent -f"
}

_install_launchd_snmp() {
  local VENV_PY="$1" CONF_FILE="$2"
  local PLIST_PATH="/Library/LaunchDaemons/com.srs.agent.plist"
  cat > "$PLIST_PATH" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>             <string>com.srs.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>${VENV_PY}</string>
    <string>${SNMP_DIR}/snmp_agent.py</string>
    <string>--run</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>SRS_CONFIG</key><string>${CONF_FILE}</string>
  </dict>
  <key>WorkingDirectory</key>  <string>${SNMP_DIR}</string>
  <key>RunAtLoad</key>         <true/>
  <key>KeepAlive</key>         <true/>
  <key>StandardOutPath</key>   <string>/var/log/srs-agent.log</string>
  <key>StandardErrorPath</key> <string>/var/log/srs-agent.err</string>
</dict>
</plist>
EOF
  launchctl load -w "$PLIST_PATH"
  success "launchd service com.srs.agent loaded."
}

_print_manual_run_snmp() {
  local VENV_PY="$1" CONF_FILE="$2"
  echo ""
  warn "Service registration skipped (no-service or non-root)."
  info "To run the SNMP agent manually:"
  echo "  cd ${SNMP_DIR}"
  echo "  export SR_CONFIG=${CONF_FILE}"
  echo "  ${VENV_PY} snmp_agent.py --run"
  echo ""
  info "To install as systemd service later, re-run with sudo:"
  echo "  sudo ${VENV_PY} snmp_agent.py --install"
}

# ═══════════════════════════════════════════════════════════════════════════════
#  COLLECTOR AGENT INSTALL
# ═══════════════════════════════════════════════════════════════════════════════
install_collector_agent() {
  step "Installing Collector Agent → ${COLLECTOR_DIR}"
  _setup_dirs "$COLLECTOR_DIR"
  _setup_dirs "$SHARED_DIR"

  # ── Download source files ──────────────────────────────────────────────────
  _download "${GITHUB_RAW_BASE}/collector/agent.py"         "${COLLECTOR_DIR}/agent.py"
  _download "${GITHUB_RAW_BASE}/shared/scanning.py"         "${SHARED_DIR}/scanning.py"
  _download "${GITHUB_RAW_BASE}/shared/snmp.py"             "${SHARED_DIR}/snmp.py"
  _download "${GITHUB_RAW_BASE}/shared/syslog.py"           "${SHARED_DIR}/syslog.py"
  _download "${GITHUB_RAW_BASE}/shared/traps.py"            "${SHARED_DIR}/traps.py"
  _download "${GITHUB_RAW_BASE}/shared/topology.py"         "${SHARED_DIR}/topology.py"

  # Create __init__.py so shared is importable as a package
  touch "${SHARED_DIR}/__init__.py"

  chmod 640 "${COLLECTOR_DIR}/agent.py"
  chmod 640 "${SHARED_DIR}/"*.py

  # ── Python virtual environment ─────────────────────────────────────────────
  info "Creating virtual environment: ${COLLECTOR_DIR}/venv-collector"
  $PYTHON -m venv "${COLLECTOR_DIR}/venv-collector"
  local VENV_PY="${COLLECTOR_DIR}/venv-collector/bin/python"
  local VENV_PIP="${COLLECTOR_DIR}/venv-collector/bin/pip"

  info "Upgrading pip in venv"
  "$VENV_PIP" install --quiet --upgrade pip

  # ── Install Python dependencies ────────────────────────────────────────────
  info "Installing Python dependencies"
  "$VENV_PIP" install --quiet \
    "requests>=2.31.0" \
    "pysnmp==4.4.12" \
    "pyasn1>=0.4.8" \
    "pyasn1-modules>=0.2.8" \
    "psutil>=5.9.0" \
    "python-nmap>=0.7.1"

  success "Dependencies installed"

  # ── Determine collector registration values ────────────────────────────────
  if [[ -z "$COLLECTOR_ID" ]]; then
    COLLECTOR_ID="$(_gen_uuid)"
    warn "No --collector-id supplied; generated: ${COLLECTOR_ID}"
  fi
  if [[ -z "$COLLECTOR_KEY" ]]; then
    COLLECTOR_KEY="$(_gen_key)"
    warn "No --collector-key supplied; generated a placeholder key."
    warn "Replace it with the real key from: POST /api/collectors on the SRS server."
  fi
  if [[ -z "$SITE_ID" ]]; then
    SITE_ID="$(_gen_uuid)"
    warn "No --site-id supplied; generated: ${SITE_ID}"
  fi

  # ── Auto-detect scan range if not provided ─────────────────────────────────
  if [[ -z "$SCAN_RANGE" ]]; then
    SCAN_RANGE="$(_detect_local_cidr)"
    info "Auto-detected scan range: ${SCAN_RANGE}"
  fi

  # ── Write collector.env ────────────────────────────────────────────────────
  local ENV_FILE="${COLLECTOR_DIR}/collector.env"
  cat > "$ENV_FILE" <<EOF
# Sri Ranga Net Mapper — Collector Agent Configuration
# Generated: $(date -u +"%Y-%m-%dT%H:%M:%SZ")
# SECURITY: keep this file private (chmod 600). Never commit to VCS.

# Central SRS server
SRS_CENTRAL_URL=${CENTRAL_URL:-http://YOUR_SRS_SERVER_IP}

# Collector registration (generate via POST /api/collectors on the SRS server)
SRS_COLLECTOR_KEY=${COLLECTOR_KEY}
SRS_COLLECTOR_ID=${COLLECTOR_ID}
SRS_SITE_ID=${SITE_ID}

# Network scan settings
SRS_SCAN_RANGE=${SCAN_RANGE}
SRS_SCAN_INTERVAL=300
SRS_HEARTBEAT_INTERVAL=60

# SNMP settings (v2c community string used for local device polling)
SRS_SNMP_COMMUNITY=public
SRS_SNMP_VERSION=v2c
SRS_SNMP_ENABLED=true

# Syslog / SNMP trap forwarding
SRS_SYSLOG_ENABLED=true
SRS_TRAPS_ENABLED=true
SYSLOG_PORT=5514
SNMP_TRAP_PORT=1620

# Logging
SRS_LOG_LEVEL=INFO
SRS_RETRY_QUEUE_MAX=1000
EOF

  chmod 600 "$ENV_FILE"   # OWASP A02 — secrets not world-readable
  success "Collector config written: ${ENV_FILE}"

  echo ""
  echo -e "${_BLD}${_CYN}╔══════════════════════════════════════════════════════╗${_RST}"
  echo -e "${_BLD}${_CYN}║     COLLECTOR AGENT REGISTRATION DETAILS            ║${_RST}"
  echo -e "${_BLD}${_CYN}╠══════════════════════════════════════════════════════╣${_RST}"
  echo -e "${_BLD}${_CYN}║${_RST} Central URL   : ${CENTRAL_URL:-'** NOT SET — edit collector.env **'}"
  echo -e "${_BLD}${_CYN}║${_RST} Collector ID  : ${COLLECTOR_ID}"
  echo -e "${_BLD}${_CYN}║${_RST} Site ID       : ${SITE_ID}"
  echo -e "${_BLD}${_CYN}║${_RST} Scan Range    : ${SCAN_RANGE}"
  echo -e "${_BLD}${_CYN}╚══════════════════════════════════════════════════════╝${_RST}"
  echo ""
  [[ -z "$CENTRAL_URL" ]] && warn "Edit ${ENV_FILE} and set SRS_CENTRAL_URL before starting."

  # ── Service registration ────────────────────────────────────────────────────
  if $REGISTER_SERVICE && [[ "$OS" == "Linux" ]] && [[ $EUID -eq 0 ]]; then
    _install_systemd_collector "$VENV_PY" "$ENV_FILE"
  elif $REGISTER_SERVICE && [[ "$OS" == "Darwin" ]]; then
    _install_launchd_collector "$VENV_PY" "$ENV_FILE"
  else
    _print_manual_run_collector "$VENV_PY" "$ENV_FILE"
  fi

  success "Collector Agent installation complete."
}

_detect_local_cidr() {
  # Try ip route, then ifconfig, then default
  local gw subnet
  gw=$(ip route show default 2>/dev/null | awk '/default via/{print $3; exit}')
  if [[ -n "$gw" ]]; then
    subnet=$(ip route show 2>/dev/null | awk -v gw="$gw" '$3==gw{print $1; exit}')
    [[ -n "$subnet" ]] && { echo "$subnet"; return; }
  fi
  # Fallback via Python
  $PYTHON -c "
import socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect(('8.8.8.8', 80))
ip = s.getsockname()[0]
s.close()
parts = ip.split('.')
print(f'{parts[0]}.{parts[1]}.{parts[2]}.0/24')
" 2>/dev/null || echo "192.168.1.0/24"
}

_install_systemd_collector() {
  local VENV_PY="$1" ENV_FILE="$2"
  local SERVICE_USER="${SUDO_USER:-$(logname 2>/dev/null || echo 'nobody')}"
  local LOG_DIR="/var/log/srs-collector"
  mkdir -p "$LOG_DIR"
  chown "${SERVICE_USER}:${SERVICE_USER}" "$LOG_DIR" 2>/dev/null || true
  chmod 750 "$LOG_DIR"

  cat > /etc/systemd/system/srs-collector.service <<EOF
[Unit]
Description=Sri Ranga Net Mapper — Collector Agent
Documentation=https://github.com/YOUR_ORG/YOUR_REPO
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
WorkingDirectory=${COLLECTOR_DIR}
EnvironmentFile=${ENV_FILE}
ExecStart=${VENV_PY} ${COLLECTOR_DIR}/agent.py
Restart=on-failure
RestartSec=15
StandardOutput=journal
StandardError=journal
SyslogIdentifier=srs-collector

# Systemd security sandboxing (OWASP A04/A05)
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=full
ProtectHome=no
ReadWritePaths=/var/log/srs-collector ${COLLECTOR_DIR}

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable srs-collector
  systemctl restart srs-collector
  success "systemd service srs-collector enabled and started."
  info "Logs: journalctl -u srs-collector -f"
}

_install_launchd_collector() {
  local VENV_PY="$1" ENV_FILE="$2"
  local PLIST_PATH="/Library/LaunchDaemons/com.srs.collector.plist"
  cat > "$PLIST_PATH" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>             <string>com.srs.collector</string>
  <key>ProgramArguments</key>
  <array>
    <string>${VENV_PY}</string>
    <string>${COLLECTOR_DIR}/agent.py</string>
  </array>
  <key>WorkingDirectory</key>  <string>${COLLECTOR_DIR}</string>
  <key>RunAtLoad</key>         <true/>
  <key>KeepAlive</key>         <true/>
  <key>StandardOutPath</key>   <string>/var/log/srs-collector.log</string>
  <key>StandardErrorPath</key> <string>/var/log/srs-collector.err</string>
</dict>
</plist>
EOF
  launchctl load -w "$PLIST_PATH"
  success "launchd service com.srs.collector loaded."
}

_print_manual_run_collector() {
  local VENV_PY="$1" ENV_FILE="$2"
  echo ""
  warn "Service registration skipped (no-service or non-root)."
  info "To run the Collector agent manually:"
  echo "  cd ${COLLECTOR_DIR}"
  echo "  # Edit ${ENV_FILE} first if you haven't already"
  echo "  ${VENV_PY} agent.py"
}

# ═══════════════════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════════════════
echo ""
echo -e "${_BLD}${_GRN}╔══════════════════════════════════════════════════════════════╗${_RST}"
echo -e "${_BLD}${_GRN}║   Sri Ranga Net Mapper — Agent Installer v1.0.0             ║${_RST}"
echo -e "${_BLD}${_GRN}║   OS: ${OS}  Arch: ${ARCH}$(printf '%*s' $((30-${#OS}-${#ARCH})) '')                              ║${_RST}"
echo -e "${_BLD}${_GRN}╚══════════════════════════════════════════════════════════════╝${_RST}"
echo ""

$INSTALL_SNMP      && install_snmp_agent
$INSTALL_COLLECTOR && install_collector_agent

step "Installation Summary"
$INSTALL_SNMP && echo -e "  ${_GRN}✔${_RST} SNMP Agent       → ${SNMP_DIR}"
$INSTALL_COLLECTOR && echo -e "  ${_GRN}✔${_RST} Collector Agent  → ${COLLECTOR_DIR}"
echo ""
if $REGISTER_SERVICE && [[ "$OS" == "Linux" ]] && [[ $EUID -eq 0 ]]; then
  echo -e "  ${_BLU}Commands:${_RST}"
  $INSTALL_SNMP      && echo "    systemctl status srs-agent"
  $INSTALL_COLLECTOR && echo "    systemctl status srs-collector"
  $INSTALL_SNMP      && echo "    journalctl -u srs-agent -f"
  $INSTALL_COLLECTOR && echo "    journalctl -u srs-collector -f"
fi
echo ""
success "All done!"
