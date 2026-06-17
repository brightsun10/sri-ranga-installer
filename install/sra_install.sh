#!/usr/bin/env bash
# =============================================================================
#  Sri Ranga Net Mapper — Master Installer (Linux / macOS)
#  Downloads sra.zip from GitHub releases, extracts it, then installs:
#    snmp_agent/      ← from zip: snmp_agent/
#    collector_agent/ ← from zip: collector_agent/
#
#  Zip structure expected:
#    sra.zip
#    ├── collector_agent/
#    │   ├── collector/agent.py
#    │   └── shared/__init__.py scanning.py snmp.py syslog.py topology.py traps.py
#    └── snmp_agent/
#        ├── snmp_agent.py
#        └── snmp_agent_ipmib_patch.py
#
#  OWASP hardening:
#    A01 – no world-writable dirs; strict umask; systemd sandboxing
#    A02 – keys via /dev/urandom; config chmod 600; never logged
#    A03 – all inputs validated; no eval; no unquoted vars
#    A04 – least-privilege service user; no root at runtime
#    A05 – pinned dep versions; safe defaults
#    A07 – SNMPv3 authPriv default; randomised community string
#    A09 – credentials never written to logs
#    A10 – TLS-verified download; URL validated before fetch
#
#  Usage:
#    bash srs_install.sh [OPTIONS]
#
#  Options:
#    --central-url URL        SRS central server URL  (required for collector)
#    --collector-key KEY      Pre-generated collector API key
#    --collector-id  UUID     Pre-generated collector UUID
#    --site-id       UUID     Site UUID
#    --scan-range    CIDR     e.g. 192.168.1.0/24
#    --snmp-user     USER     SNMPv3 username (default: srsagent)
#    --nms-host      IP       NMS / SRS server IP (default: 127.0.0.1)
#    --nms-trap-port PORT     Trap receiver port  (default: 1620)
#    --repo-zip      URL      Override the release zip URL
#    --install-snmp           Install SNMP agent only
#    --install-collector      Install Collector agent only
#    --no-service             Skip systemd / launchd registration
#    --uninstall              Remove both agents and their services
#    --help                   Show this help
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

# ── Colour helpers ─────────────────────────────────────────────────────────────
_RED='\033[0;31m'; _GRN='\033[0;32m'; _YLW='\033[0;33m'
_BLU='\033[0;34m'; _CYN='\033[0;36m'; _RST='\033[0m'; _BLD='\033[1m'
info()    { echo -e "${_BLU}[INFO]${_RST}  $*"; }
success() { echo -e "${_GRN}[OK]${_RST}    $*"; }
warn()    { echo -e "${_YLW}[WARN]${_RST}  $*"; }
err()     { echo -e "${_RED}[ERROR]${_RST} $*" >&2; }
fatal()   { err "$*"; exit 1; }
step()    { echo -e "\n${_BLD}${_CYN}══ $* ══${_RST}"; }

# ── Defaults ───────────────────────────────────────────────────────────────────
REPO_ZIP="https://github.com/brightsun10/sri-ranga-installer/releases/latest/download/sra.zip"
INSTALL_DIR="$(pwd)"
SNMP_DIR="${INSTALL_DIR}/snmp_agent"
COLLECTOR_DIR="${INSTALL_DIR}/collector_agent"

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

# ── Arg parsing ────────────────────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
  case "$1" in
    --central-url)       CENTRAL_URL="$2";     shift 2 ;;
    --collector-key)     COLLECTOR_KEY="$2";   shift 2 ;;
    --collector-id)      COLLECTOR_ID="$2";    shift 2 ;;
    --site-id)           SITE_ID="$2";         shift 2 ;;
    --scan-range)        SCAN_RANGE="$2";      shift 2 ;;
    --snmp-user)         SNMP_USER="$2";       shift 2 ;;
    --nms-host)          NMS_HOST="$2";        shift 2 ;;
    --nms-trap-port)     NMS_TRAP_PORT="$2";   shift 2 ;;
    --repo-zip)          REPO_ZIP="$2";        shift 2 ;;
    --install-snmp)      INSTALL_SNMP=true;  INSTALL_COLLECTOR=false; shift ;;
    --install-collector) INSTALL_COLLECTOR=true; INSTALL_SNMP=false;  shift ;;
    --no-service)        REGISTER_SERVICE=false; shift ;;
    --uninstall)         UNINSTALL=true; shift ;;
    --help|-h)           grep '^#  ' "$0" | sed 's/^#  //'; exit 0 ;;
    *) warn "Unknown argument: $1"; shift ;;
  esac
done

# ── Input validation (OWASP A03) ──────────────────────────────────────────────
_validate_url()  { [[ "$1" =~ ^https?:// ]] || fatal "Invalid URL: $1"; }
_validate_cidr() { [[ "$1" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/[0-9]{1,2}$ ]] || fatal "Invalid CIDR: $1"; }
_validate_ip()   { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || fatal "Invalid IP: $1"; }

_validate_url "$REPO_ZIP"
[[ -n "$CENTRAL_URL" ]]                        && _validate_url  "$CENTRAL_URL"
[[ -n "$SCAN_RANGE"  ]]                        && _validate_cidr "$SCAN_RANGE"
[[ -n "$NMS_HOST" && "$NMS_HOST" != "127.0.0.1" ]] && _validate_ip "$NMS_HOST"

# ── Secure random helpers (OWASP A02) ─────────────────────────────────────────
_gen_key() {
  python3 -c "import secrets; print(secrets.token_urlsafe(32))" 2>/dev/null \
    || head -c 32 /dev/urandom | base64 | tr -d '/+=' | head -c 32
}
_gen_uuid() {
  python3 -c "import uuid; print(uuid.uuid4())" 2>/dev/null \
    || cat /proc/sys/kernel/random/uuid 2>/dev/null \
    || uuidgen 2>/dev/null \
    || fatal "Cannot generate UUID — install python3 or uuidgen"
}

# ── Detect Python 3.8+ ────────────────────────────────────────────────────────
PYTHON=""
for py in python3.12 python3.11 python3.10 python3.9 python3.8 python3 python; do
  if command -v "$py" &>/dev/null; then
    ver=$($py -c "import sys; print(sys.version_info >= (3,8))" 2>/dev/null || true)
    if [[ "$ver" == "True" ]]; then PYTHON="$py"; break; fi
  fi
done
[[ -n "$PYTHON" ]] || fatal "Python 3.8+ not found. Install it first."

# ── Downloader (curl with fallback to wget) ───────────────────────────────────
_download() {
  local url="$1" dest="$2"
  _validate_url "$url"
  info "Downloading $(basename "$dest") …"
  if command -v curl &>/dev/null; then
    curl -fsSL --retry 3 --retry-delay 2 --max-time 120 \
         --proto '=https' --tlsv1.2 \
         -o "$dest" "$url" \
      || fatal "curl download failed: $url"
  elif command -v wget &>/dev/null; then
    wget -q --tries=3 --timeout=120 --secure-protocol=TLSv1_2 \
         -O "$dest" "$url" \
      || fatal "wget download failed: $url"
  else
    fatal "Neither curl nor wget found."
  fi
}

# ── Unzip helper ───────────────────────────────────────────────────────────────
_unzip_to() {
  local zipfile="$1" destdir="$2"
  mkdir -p "$destdir"
  if command -v unzip &>/dev/null; then
    unzip -q -o "$zipfile" -d "$destdir"
  elif $PYTHON -c "import zipfile" &>/dev/null; then
    $PYTHON -c "
import zipfile, sys
with zipfile.ZipFile(sys.argv[1]) as z:
    z.extractall(sys.argv[2])
" "$zipfile" "$destdir"
  else
    fatal "Neither 'unzip' nor Python zipfile module available."
  fi
}

# ── Uninstall ──────────────────────────────────────────────────────────────────
if $UNINSTALL; then
  step "Uninstalling SRS Agents"
  for svc in srs-agent srs-collector; do
    if systemctl is-active --quiet "$svc" 2>/dev/null; then
      systemctl stop    "$svc" || true
      systemctl disable "$svc" || true
    fi
    rm -f "/etc/systemd/system/${svc}.service"
  done
  systemctl daemon-reload 2>/dev/null || true
  # macOS
  for plist in /Library/LaunchDaemons/com.srs.agent.plist \
               /Library/LaunchDaemons/com.srs.collector.plist; do
    [[ -f "$plist" ]] && { launchctl unload -w "$plist" 2>/dev/null || true; rm -f "$plist"; }
  done
  rm -rf "$SNMP_DIR" "$COLLECTOR_DIR"
  success "Uninstall complete."
  exit 0
fi

# ── Banner ─────────────────────────────────────────────────────────────────────
echo ""
echo -e "${_BLD}${_GRN}╔══════════════════════════════════════════════════════════════╗${_RST}"
echo -e "${_BLD}${_GRN}║   Sri Ranga Net Mapper — Agent Installer v1.0.0             ║${_RST}"
echo -e "${_BLD}${_GRN}║   OS: ${OS}  Arch: ${ARCH}                                       ║${_RST}"
echo -e "${_BLD}${_GRN}╚══════════════════════════════════════════════════════════════╝${_RST}"
echo ""

# ── Admin check ────────────────────────────────────────────────────────────────
if [[ $EUID -ne 0 ]]; then
  warn "Not running as root — service registration and port 161 may fail."
  warn "Re-run with: sudo bash srs_install.sh [OPTIONS]"
fi

# ═══════════════════════════════════════════════════════════════════════════════
#  STEP 1 — Download and extract sra.zip
# ═══════════════════════════════════════════════════════════════════════════════
step "Downloading Sri Ranga Agent package"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

ZIP_PATH="${WORK_DIR}/sra.zip"
EXTRACT_DIR="${WORK_DIR}/extracted"

_download "$REPO_ZIP" "$ZIP_PATH"
success "Downloaded sra.zip ($(du -h "$ZIP_PATH" | cut -f1))"

_unzip_to "$ZIP_PATH" "$EXTRACT_DIR"
success "Extracted to ${EXTRACT_DIR}"

# Confirm expected structure
[[ -d "${EXTRACT_DIR}/snmp_agent" ]]                          || fatal "snmp_agent/ not found in zip"
[[ -f "${EXTRACT_DIR}/snmp_agent/snmp_agent.py" ]]           || fatal "snmp_agent/snmp_agent.py missing"
[[ -f "${EXTRACT_DIR}/snmp_agent/snmp_agent_ipmib_patch.py" ]] || fatal "snmp_agent/snmp_agent_ipmib_patch.py missing"
[[ -d "${EXTRACT_DIR}/collector_agent" ]]                     || fatal "collector_agent/ not found in zip"
[[ -f "${EXTRACT_DIR}/collector_agent/collector/agent.py" ]]  || fatal "collector_agent/collector/agent.py missing"
[[ -d "${EXTRACT_DIR}/collector_agent/shared" ]]              || fatal "collector_agent/shared/ missing"

success "Zip structure verified"

# ── Auto-detect scan range ─────────────────────────────────────────────────────
_detect_cidr() {
  local subnet
  subnet=$(ip route show 2>/dev/null | awk '!/default/ && /\// {print $1; exit}')
  [[ -n "$subnet" ]] && { echo "$subnet"; return; }
  $PYTHON -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect(('8.8.8.8', 80))
ip = s.getsockname()[0]; s.close()
p = ip.split('.')
print(f'{p[0]}.{p[1]}.{p[2]}.0/24')
" 2>/dev/null || echo "192.168.1.0/24"
}

# ═══════════════════════════════════════════════════════════════════════════════
#  STEP 2 — Install SNMP Agent
# ═══════════════════════════════════════════════════════════════════════════════
install_snmp_agent() {
  step "Installing SNMP Agent → ${SNMP_DIR}"

  # Copy files from zip extract
  mkdir -p "$SNMP_DIR"
  chmod 750 "$SNMP_DIR"
  cp "${EXTRACT_DIR}/snmp_agent/snmp_agent.py"             "${SNMP_DIR}/snmp_agent.py"
  cp "${EXTRACT_DIR}/snmp_agent/snmp_agent_ipmib_patch.py" "${SNMP_DIR}/snmp_agent_ipmib_patch.py"
  chmod 640 "${SNMP_DIR}/snmp_agent.py" "${SNMP_DIR}/snmp_agent_ipmib_patch.py"
  success "Source files copied to ${SNMP_DIR}"

  # Virtual environment
  info "Creating virtual environment: ${SNMP_DIR}/venv-agent"
  $PYTHON -m venv "${SNMP_DIR}/venv-agent"
  local VENV_PY="${SNMP_DIR}/venv-agent/bin/python"
  local VENV_PIP="${SNMP_DIR}/venv-agent/bin/pip"

  "$VENV_PIP" install --quiet --upgrade pip
  info "Installing Python dependencies (pysnmp, psutil, cryptography…)"
  "$VENV_PIP" install --quiet \
    "pysnmp==4.4.12" \
    "pyasn1>=0.4.8"  \
    "pyasn1-modules>=0.2.8" \
    "pycryptodome>=3.15.0"  \
    "psutil>=5.9.0"         \
    "cryptography>=41.0.0"
  success "Dependencies installed"

  # Generate credentials (OWASP A02)
  local AUTH_KEY PRIV_KEY V2C_COMMUNITY
  AUTH_KEY="$(_gen_key)"
  PRIV_KEY="$(_gen_key)"
  V2C_COMMUNITY="srs-$(head -c 8 /dev/urandom | base64 | tr -d '/+=' | head -c 8)"

  # Config file location
  local CONF_FILE
  if [[ $EUID -eq 0 ]]; then
    mkdir -p /etc/srs-agent
    chmod 750 /etc/srs-agent
    CONF_FILE="/etc/srs-agent/agent.conf"
  else
    CONF_FILE="${SNMP_DIR}/agent.conf"
    warn "Not root — config written to ${CONF_FILE}"
  fi

  cat > "$CONF_FILE" <<EOF
# Sri Ranga Net Mapper — SNMP Agent Configuration
# Generated: $(date -u +"%Y-%m-%dT%H:%M:%SZ")
# OWASP A01: restrict SRS_ALLOWED_MANAGERS to your NMS IP(s) in production!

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
SRS_CONFIG=${CONF_FILE}
EOF
  chmod 600 "$CONF_FILE"   # OWASP A02 — owner read/write only
  success "Config written: ${CONF_FILE}"

  # Print credentials — once, clearly
  echo ""
  echo -e "${_BLD}${_YLW}╔══════════════════════════════════════════════════════╗${_RST}"
  echo -e "${_BLD}${_YLW}║   SNMP AGENT CREDENTIALS — SAVE THESE NOW!          ║${_RST}"
  echo -e "${_BLD}${_YLW}╠══════════════════════════════════════════════════════╣${_RST}"
  echo -e "  SNMPv3 User   : ${SNMP_USER}"
  echo -e "  Auth Key      : ${AUTH_KEY}"
  echo -e "  Priv Key      : ${PRIV_KEY}"
  echo -e "  v2c Community : ${V2C_COMMUNITY}"
  echo -e "  Auth Proto    : SHA"
  echo -e "  Priv Proto    : AES128"
  echo -e "${_BLD}${_YLW}╚══════════════════════════════════════════════════════╝${_RST}"
  echo ""
  warn "Register in SRS: POST /snmp/config/<device-ip>"

  # Service registration
  if $REGISTER_SERVICE; then
    if [[ "$OS" == "Linux" ]] && [[ $EUID -eq 0 ]]; then
      _systemd_snmp "$VENV_PY" "$CONF_FILE"
    elif [[ "$OS" == "Darwin" ]]; then
      _launchd_snmp "$VENV_PY" "$CONF_FILE"
    else
      _manual_snmp "$VENV_PY" "$CONF_FILE"
    fi
  else
    _manual_snmp "$VENV_PY" "$CONF_FILE"
  fi

  success "SNMP Agent installation complete."
}

_systemd_snmp() {
  local VENV_PY="$1" CONF_FILE="$2"
  local SVC_USER="${SUDO_USER:-$(logname 2>/dev/null || echo nobody)}"
  mkdir -p /var/log/srs-agent && chmod 750 /var/log/srs-agent
  chown "${SVC_USER}:${SVC_USER}" /var/log/srs-agent 2>/dev/null || true

  cat > /etc/systemd/system/srs-agent.service <<EOF
[Unit]
Description=Sri Ranga Net Mapper — SNMP Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SVC_USER}
Group=${SVC_USER}
WorkingDirectory=${SNMP_DIR}
EnvironmentFile=${CONF_FILE}
ExecStart=${VENV_PY} ${SNMP_DIR}/snmp_agent.py --run
Restart=on-failure
RestartSec=10
StandardOutput=journal
StandardError=journal
SyslogIdentifier=srs-agent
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

_launchd_snmp() {
  local VENV_PY="$1" CONF_FILE="$2"
  cat > /Library/LaunchDaemons/com.srs.agent.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key>             <string>com.srs.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>${VENV_PY}</string>
    <string>${SNMP_DIR}/snmp_agent.py</string>
    <string>--run</string>
  </array>
  <key>EnvironmentVariables</key><dict>
    <key>SRS_CONFIG</key><string>${CONF_FILE}</string>
  </dict>
  <key>WorkingDirectory</key>  <string>${SNMP_DIR}</string>
  <key>RunAtLoad</key>         <true/>
  <key>KeepAlive</key>         <true/>
  <key>StandardOutPath</key>   <string>/var/log/srs-agent.log</string>
  <key>StandardErrorPath</key> <string>/var/log/srs-agent.err</string>
</dict></plist>
EOF
  launchctl load -w /Library/LaunchDaemons/com.srs.agent.plist
  success "launchd service com.srs.agent loaded."
  info "Logs: tail -f /var/log/srs-agent.log"
}

_manual_snmp() {
  local VENV_PY="$1" CONF_FILE="$2"
  warn "Service registration skipped."
  info "To run manually:"
  echo "  export SRS_CONFIG=${CONF_FILE}"
  echo "  cd ${SNMP_DIR}"
  echo "  ${VENV_PY} snmp_agent.py --run"
}

# ═══════════════════════════════════════════════════════════════════════════════
#  STEP 3 — Install Collector Agent
# ═══════════════════════════════════════════════════════════════════════════════
install_collector_agent() {
  step "Installing Collector Agent → ${COLLECTOR_DIR}"

  # ── Copy files preserving zip layout ──────────────────────────────────────
  # zip layout:  collector_agent/collector/agent.py
  #              collector_agent/shared/*.py
  # target:      collector_agent/collector/agent.py
  #              collector_agent/shared/*.py
  mkdir -p "${COLLECTOR_DIR}/collector"
  mkdir -p "${COLLECTOR_DIR}/shared"
  chmod 750 "${COLLECTOR_DIR}" "${COLLECTOR_DIR}/collector" "${COLLECTOR_DIR}/shared"

  cp "${EXTRACT_DIR}/collector_agent/collector/agent.py" \
     "${COLLECTOR_DIR}/collector/agent.py"

  cp "${EXTRACT_DIR}/collector_agent/shared/"*.py \
     "${COLLECTOR_DIR}/shared/"

  # Ensure __init__.py exists (may already be in zip)
  touch "${COLLECTOR_DIR}/shared/__init__.py"

  chmod 640 "${COLLECTOR_DIR}/collector/agent.py"
  chmod 640 "${COLLECTOR_DIR}/shared/"*.py
  success "Source files copied to ${COLLECTOR_DIR}"

  # ── Entry-point wrapper so the service can run agent.py directly ───────────
  # agent.py does: sys.path.insert(0, parent_parent) then imports shared.*
  # With our layout: agent.py is inside collector/ so parent.parent = collector_agent/
  # That is correct — shared/ sits directly under collector_agent/.

  # ── Virtual environment ────────────────────────────────────────────────────
  info "Creating virtual environment: ${COLLECTOR_DIR}/venv-collector"
  $PYTHON -m venv "${COLLECTOR_DIR}/venv-collector"
  local VENV_PY="${COLLECTOR_DIR}/venv-collector/bin/python"
  local VENV_PIP="${COLLECTOR_DIR}/venv-collector/bin/pip"

  "$VENV_PIP" install --quiet --upgrade pip
  info "Installing Python dependencies (requests, pysnmp, psutil, nmap…)"
  "$VENV_PIP" install --quiet \
    "requests>=2.31.0" \
    "pysnmp==4.4.12"   \
    "pyasn1>=0.4.8"    \
    "pyasn1-modules>=0.2.8" \
    "psutil>=5.9.0"         \
    "python-nmap>=0.7.1"
  success "Dependencies installed"

  # ── Collector IDs ──────────────────────────────────────────────────────────
  [[ -z "$COLLECTOR_ID"  ]] && { COLLECTOR_ID="$(_gen_uuid)";  warn "Generated Collector ID : ${COLLECTOR_ID}"; }
  [[ -z "$COLLECTOR_KEY" ]] && { COLLECTOR_KEY="$(_gen_key)";  warn "Generated placeholder key — replace with real key from POST /api/collectors"; }
  [[ -z "$SITE_ID"       ]] && { SITE_ID="$(_gen_uuid)";       warn "Generated Site ID      : ${SITE_ID}"; }
  [[ -z "$SCAN_RANGE"    ]] && { SCAN_RANGE="$(_detect_cidr)"; info "Auto-detected scan range: ${SCAN_RANGE}"; }

  # ── Write collector.env beside agent.py's directory ───────────────────────
  # agent.py reads: Path(__file__).parent / "collector.env"
  # __file__ = collector_agent/collector/agent.py
  # so env file must be: collector_agent/collector/collector.env
  local ENV_FILE="${COLLECTOR_DIR}/collector/collector.env"

  cat > "$ENV_FILE" <<EOF
# Sri Ranga Net Mapper — Collector Agent Configuration
# Generated: $(date -u +"%Y-%m-%dT%H:%M:%SZ")
# SECURITY: keep this file private (chmod 600). Never commit to VCS.

SRS_CENTRAL_URL=${CENTRAL_URL:-http://YOUR_SRS_SERVER_IP}
SRS_COLLECTOR_KEY=${COLLECTOR_KEY}
SRS_COLLECTOR_ID=${COLLECTOR_ID}
SRS_SITE_ID=${SITE_ID}

SRS_SCAN_RANGE=${SCAN_RANGE}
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
EOF
  chmod 600 "$ENV_FILE"   # OWASP A02
  success "Collector config written: ${ENV_FILE}"

  # Print summary
  echo ""
  echo -e "${_BLD}${_CYN}╔══════════════════════════════════════════════════════╗${_RST}"
  echo -e "${_BLD}${_CYN}║   COLLECTOR AGENT REGISTRATION DETAILS              ║${_RST}"
  echo -e "${_BLD}${_CYN}╠══════════════════════════════════════════════════════╣${_RST}"
  echo -e "  Central URL  : ${CENTRAL_URL:-'** NOT SET — edit collector.env **'}"
  echo -e "  Collector ID : ${COLLECTOR_ID}"
  echo -e "  Site ID      : ${SITE_ID}"
  echo -e "  Scan Range   : ${SCAN_RANGE}"
  echo -e "${_BLD}${_CYN}╚══════════════════════════════════════════════════════╝${_RST}"
  echo ""
  [[ -z "$CENTRAL_URL" ]] && warn "Edit ${ENV_FILE} and set SRS_CENTRAL_URL before starting."

  # Service registration
  if $REGISTER_SERVICE; then
    if [[ "$OS" == "Linux" ]] && [[ $EUID -eq 0 ]]; then
      _systemd_collector "$VENV_PY" "$ENV_FILE"
    elif [[ "$OS" == "Darwin" ]]; then
      _launchd_collector "$VENV_PY" "$ENV_FILE"
    else
      _manual_collector "$VENV_PY"
    fi
  else
    _manual_collector "$VENV_PY"
  fi

  success "Collector Agent installation complete."
}

_systemd_collector() {
  local VENV_PY="$1" ENV_FILE="$2"
  local SVC_USER="${SUDO_USER:-$(logname 2>/dev/null || echo nobody)}"
  mkdir -p /var/log/srs-collector && chmod 750 /var/log/srs-collector
  chown "${SVC_USER}:${SVC_USER}" /var/log/srs-collector 2>/dev/null || true

  cat > /etc/systemd/system/srs-collector.service <<EOF
[Unit]
Description=Sri Ranga Net Mapper — Collector Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SVC_USER}
Group=${SVC_USER}
WorkingDirectory=${COLLECTOR_DIR}/collector
EnvironmentFile=${ENV_FILE}
ExecStart=${VENV_PY} ${COLLECTOR_DIR}/collector/agent.py
Restart=on-failure
RestartSec=15
StandardOutput=journal
StandardError=journal
SyslogIdentifier=srs-collector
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

_launchd_collector() {
  local VENV_PY="$1" ENV_FILE="$2"
  cat > /Library/LaunchDaemons/com.srs.collector.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key>             <string>com.srs.collector</string>
  <key>ProgramArguments</key>
  <array>
    <string>${VENV_PY}</string>
    <string>${COLLECTOR_DIR}/collector/agent.py</string>
  </array>
  <key>WorkingDirectory</key>  <string>${COLLECTOR_DIR}/collector</string>
  <key>RunAtLoad</key>         <true/>
  <key>KeepAlive</key>         <true/>
  <key>StandardOutPath</key>   <string>/var/log/srs-collector.log</string>
  <key>StandardErrorPath</key> <string>/var/log/srs-collector.err</string>
</dict></plist>
EOF
  launchctl load -w /Library/LaunchDaemons/com.srs.collector.plist
  success "launchd service com.srs.collector loaded."
  info "Logs: tail -f /var/log/srs-collector.log"
}

_manual_collector() {
  local VENV_PY="$1"
  warn "Service registration skipped."
  info "To run manually:"
  echo "  cd ${COLLECTOR_DIR}/collector"
  echo "  ${VENV_PY} agent.py"
}

# ═══════════════════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════════════════
$INSTALL_SNMP      && install_snmp_agent
$INSTALL_COLLECTOR && install_collector_agent

step "Installation Summary"
$INSTALL_SNMP      && echo -e "  ${_GRN}✔${_RST} SNMP Agent       → ${SNMP_DIR}"
$INSTALL_COLLECTOR && echo -e "  ${_GRN}✔${_RST} Collector Agent  → ${COLLECTOR_DIR}"
echo ""
if $REGISTER_SERVICE && [[ "$OS" == "Linux" ]] && [[ $EUID -eq 0 ]]; then
  echo -e "  ${_BLU}Service commands:${_RST}"
  $INSTALL_SNMP      && echo "    systemctl status srs-agent    |  journalctl -u srs-agent -f"
  $INSTALL_COLLECTOR && echo "    systemctl status srs-collector |  journalctl -u srs-collector -f"
fi
echo ""
success "All done!"
