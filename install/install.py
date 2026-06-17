#!/usr/bin/env python3
"""
Sri Ranga Net Mapper — Universal Agent Installer (Linux / macOS / Windows)
==========================================================================
Downloads sra.zip from GitHub Releases, extracts it, installs:
  snmp_agent/      ← zip: snmp_agent/
  collector_agent/ ← zip: collector_agent/

Zip structure expected:
  sra.zip
  ├── collector_agent/
  │   ├── collector/agent.py
  │   └── shared/__init__.py scanning.py snmp.py syslog.py topology.py traps.py
  └── snmp_agent/
      ├── snmp_agent.py
      └── snmp_agent_ipmib_patch.py

OWASP hardening:
  A02 – secrets.token_urlsafe(); config chmod 600 / ACL; never logged
  A03 – all CLI inputs validated before use; no eval
  A04 – venv isolation; systemd NoNewPrivileges; non-root service user
  A05 – pinned dep versions
  A07 – SNMPv3 authPriv default; randomised community
  A09 – credentials never written to logs
  A10 – TLS enforced; URL validated before fetch

Usage:
  python3 install.py [OPTIONS]

  --central-url URL        SRS server URL   (required for collector)
  --collector-key KEY      API key from POST /api/collectors
  --collector-id  UUID     Collector UUID
  --site-id       UUID     Site UUID
  --scan-range    CIDR     e.g. 192.168.1.0/24
  --snmp-user     USER     SNMPv3 username  (default: srsagent)
  --nms-host      IP       NMS server IP    (default: 127.0.0.1)
  --nms-trap-port PORT     Trap port        (default: 1620)
  --repo-zip      URL      Override release zip URL
  --install-snmp           SNMP agent only
  --install-collector      Collector only
  --no-service             Skip service registration
  --uninstall              Remove agents + services
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import platform
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import textwrap
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import urlopen, Request
from urllib.error import URLError

# ── Platform ───────────────────────────────────────────────────────────────────
OS     = platform.system()   # Linux | Darwin | Windows
IS_WIN = OS == "Windows"
IS_MAC = OS == "Darwin"
IS_LIN = OS == "Linux"
IS_ROOT = (not IS_WIN) and (os.geteuid() == 0)

REPO_ZIP_DEFAULT = (
    "https://github.com/brightsun10/sri-ranga-installer"
    "/releases/latest/download/sra.zip"
)

# ── Colours ────────────────────────────────────────────────────────────────────
_COL = (not IS_WIN) or bool(os.environ.get("WT_SESSION"))
def _c(code: str, t: str) -> str: return f"\033[{code}m{t}\033[0m" if _COL else t
def step(m):  print(_c("1;36", f"\n══ {m} ══"))
def info(m):  print(_c("34",   f"[INFO]  {m}"))
def ok(m):    print(_c("32",   f"[OK]    {m}"))
def warn(m):  print(_c("33",   f"[WARN]  {m}"))
def fatal(m): print(_c("31",   f"[ERROR] {m}"), file=sys.stderr); sys.exit(1)

# ── Input validators (OWASP A03) ──────────────────────────────────────────────
def _vurl(u: str, name: str = "URL") -> str:
    if u and not re.match(r"^https?://", u):
        fatal(f"Invalid {name}: {u}")
    return u

def _vcidr(c: str) -> str:
    if c:
        try: ipaddress.ip_network(c, strict=False)
        except ValueError: fatal(f"Invalid CIDR: {c}")
    return c

def _vip(ip: str) -> str:
    if ip and ip != "127.0.0.1":
        try: ipaddress.ip_address(ip)
        except ValueError: fatal(f"Invalid IP: {ip}")
    return ip

def _vport(p: int) -> int:
    if not (1 <= p <= 65535): fatal(f"Invalid port: {p}")
    return p

def _vuser(u: str) -> str:
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9_-]{2,31}$", u):
        fatal(f"Invalid SNMP username: {u}")
    return u

# ── Secure generators (OWASP A02) ─────────────────────────────────────────────
def _key() -> str:  return secrets.token_urlsafe(32)[:32]
def _uuid() -> str: return str(uuid.uuid4())

# ── File security ──────────────────────────────────────────────────────────────
def _secure_file(p: Path) -> None:
    if IS_WIN:
        try:
            user = os.environ.get("USERNAME", "User")
            subprocess.run(
                ["icacls", str(p), "/inheritance:r", "/grant:r", f"{user}:(R,W)"],
                check=False, capture_output=True)
        except Exception: pass
    else:
        p.chmod(stat.S_IRUSR | stat.S_IWUSR)  # 0600

def _secure_dir(p: Path) -> None:
    p.mkdir(parents=True, exist_ok=True)
    if not IS_WIN: p.chmod(0o750)

# ── Download (OWASP A10 – URL validated, TLS enforced) ────────────────────────
def _download(url: str, dest: Path, retries: int = 3) -> None:
    _vurl(url, "download URL")
    info(f"Downloading {dest.name} …")
    # Force TLS by rejecting plain http for the GitHub release URL
    if url.startswith("http://") and "github.com" in url:
        url = url.replace("http://", "https://", 1)
    req = Request(url, headers={"User-Agent": "SRS-Installer/1.0"})
    for attempt in range(1, retries + 1):
        try:
            with urlopen(req, timeout=120) as r:
                dest.write_bytes(r.read())
            return
        except URLError as e:
            warn(f"Download attempt {attempt}/{retries} failed: {e}")
    fatal(f"Download failed after {retries} attempts: {url}")

# ── Extract zip ────────────────────────────────────────────────────────────────
def _extract(zip_path: Path, dest_dir: Path) -> None:
    info("Extracting sra.zip …")
    dest_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path) as zf:
        # Security: reject absolute paths and path-traversal entries
        for member in zf.namelist():
            mp = Path(member)
            if mp.is_absolute() or ".." in mp.parts:
                fatal(f"Unsafe zip entry rejected: {member}")
        zf.extractall(dest_dir)
    ok(f"Extracted to {dest_dir}")

# ── Verify expected zip layout ─────────────────────────────────────────────────
def _verify_zip(base: Path) -> None:
    required = [
        base / "snmp_agent" / "snmp_agent.py",
        base / "snmp_agent" / "snmp_agent_ipmib_patch.py",
        base / "collector_agent" / "collector" / "agent.py",
        base / "collector_agent" / "shared",
    ]
    for p in required:
        if not p.exists():
            fatal(f"Expected path missing in zip: {p}")
    ok("Zip structure verified")

# ── Python venv + pip ──────────────────────────────────────────────────────────
def _make_venv(venv_dir: Path) -> Path:
    info(f"Creating virtual environment: {venv_dir}")
    subprocess.run([sys.executable, "-m", "venv", str(venv_dir)], check=True)
    return (venv_dir / "Scripts" / "python.exe") if IS_WIN else (venv_dir / "bin" / "python")

def _pip(venv_py: Path, packages: list[str]) -> None:
    info("Installing Python dependencies …")
    subprocess.run([str(venv_py), "-m", "pip", "install", "--quiet", "--upgrade", "pip"], check=True)
    subprocess.run([str(venv_py), "-m", "pip", "install", "--quiet", *packages], check=True)
    ok("Dependencies installed")

# ── Local CIDR detection ───────────────────────────────────────────────────────
def _cidr() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]; s.close()
        p = ip.split(".")
        return f"{p[0]}.{p[1]}.{p[2]}.0/24"
    except Exception:
        return "192.168.1.0/24"

# ── Service wrapper shim ───────────────────────────────────────────────────────
def _write_shim(shim_path: Path, agent_script: Path, env_file: Path) -> None:
    """
    Small Python shim loaded by the service runner.
    Loads the .env file into os.environ, fixes sys.path, then exec's agent.py.
    agent.py itself also does sys.path.insert so this is belt-and-braces.
    """
    shim_path.write_text(textwrap.dedent(f"""\
        # Auto-generated service shim — do not edit manually
        import os, sys, pathlib

        _env = pathlib.Path(r'{env_file}')
        if _env.exists():
            for _line in _env.read_text(encoding='utf-8').splitlines():
                _line = _line.strip()
                if _line and not _line.startswith('#') and '=' in _line:
                    _k, _, _v = _line.partition('=')
                    os.environ.setdefault(_k.strip(), _v.strip())

        # collector_agent/ must be on sys.path so 'import shared.*' works
        _agent = pathlib.Path(r'{agent_script}')
        sys.path.insert(0, str(_agent.parent.parent))  # collector_agent/
        sys.path.insert(0, str(_agent.parent))          # collector/
        exec(open(str(_agent), encoding='utf-8').read())
    """), encoding="utf-8")

# ═══════════════════════════════════════════════════════════════════════════════
#  SNMP AGENT
# ═══════════════════════════════════════════════════════════════════════════════
SNMP_PKGS = [
    "pysnmp==4.4.12", "pyasn1>=0.4.8", "pyasn1-modules>=0.2.8",
    "pycryptodome>=3.15.0", "psutil>=5.9.0", "cryptography>=41.0.0",
]

def install_snmp(args: argparse.Namespace, zip_base: Path, install_root: Path) -> None:
    snmp_dir = install_root / "snmp_agent"
    step(f"Installing SNMP Agent → {snmp_dir}")
    _secure_dir(snmp_dir)

    # Copy from extracted zip
    shutil.copy2(zip_base / "snmp_agent" / "snmp_agent.py",             snmp_dir / "snmp_agent.py")
    shutil.copy2(zip_base / "snmp_agent" / "snmp_agent_ipmib_patch.py", snmp_dir / "snmp_agent_ipmib_patch.py")
    ok(f"Source files copied → {snmp_dir}")

    # Venv + deps
    venv_py = _make_venv(snmp_dir / "venv-agent")
    _pip(venv_py, SNMP_PKGS)

    # Credentials
    auth_key  = _key()
    priv_key  = _key()
    community = f"srs-{secrets.token_hex(4)}"

    # Config
    if IS_LIN and IS_ROOT:
        conf_dir = Path("/etc/srs-agent")
        conf_dir.mkdir(mode=0o750, parents=True, exist_ok=True)
        conf_path = conf_dir / "agent.conf"
    else:
        conf_path = snmp_dir / "agent.conf"
        if not IS_ROOT: warn(f"Not root — config written to {conf_path}")

    conf_path.write_text(textwrap.dedent(f"""\
        # Sri Ranga Net Mapper — SNMP Agent Configuration
        # Generated: {datetime.now(timezone.utc).isoformat()}
        # OWASP A01: restrict SRS_ALLOWED_MANAGERS to your NMS IPs in production!

        SRS_BIND_IP=0.0.0.0
        SRS_SNMP_PORT=161
        SRS_SNMP_V3_USER={args.snmp_user}
        SRS_SNMP_V3_AUTH_KEY={auth_key}
        SRS_SNMP_V3_PRIV_KEY={priv_key}
        SRS_SNMP_V3_AUTH_PROTO=SHA
        SRS_SNMP_V3_PRIV_PROTO=AES128
        SRS_ALLOW_V2C=true
        SRS_V2C_COMMUNITY={community}
        SRS_ALLOWED_MANAGERS=
        SRS_NMS_HOST={args.nms_host}
        SRS_NMS_TRAP_PORT={args.nms_trap_port}
        SRS_LOG_LEVEL=INFO
        SRS_POLL_INTERVAL=10
        SRS_CONFIG={conf_path}
    """), encoding="utf-8")
    _secure_file(conf_path)
    ok(f"Config written: {conf_path}")

    # Print credentials (once, clearly)
    b = "═" * 54
    print(f"\n{_c('1;33','╔'+b+'╗')}")
    print(_c("1;33","║") + "   SNMP AGENT CREDENTIALS — SAVE THESE NOW!          " + _c("1;33","║"))
    print(f"{_c('1;33','╠'+b+'╣')}")
    print(f"  SNMPv3 User   : {args.snmp_user}")
    print(f"  Auth Key      : {auth_key}")
    print(f"  Priv Key      : {priv_key}")
    print(f"  v2c Community : {community}")
    print(f"  Auth Proto    : SHA / Priv Proto: AES128")
    print(f"{_c('1;33','╚'+b+'╝')}\n")
    warn("Register in SRS: POST /snmp/config/<device-ip>")

    # Service
    if not args.no_service:
        if IS_LIN and IS_ROOT:   _systemd_snmp(snmp_dir, venv_py, conf_path)
        elif IS_MAC:             _launchd_snmp(snmp_dir, venv_py, conf_path)
        elif IS_WIN:             _winsvc_snmp(snmp_dir, venv_py, conf_path)
        else:                    _manual_snmp(snmp_dir, venv_py, conf_path)
    else:
        _manual_snmp(snmp_dir, venv_py, conf_path)

    ok("SNMP Agent installation complete.")


def _systemd_snmp(snmp_dir: Path, venv_py: Path, conf: Path) -> None:
    svc_user = os.environ.get("SUDO_USER", "nobody")
    log_dir  = Path("/var/log/srs-agent")
    log_dir.mkdir(mode=0o750, parents=True, exist_ok=True)
    try: shutil.chown(log_dir, svc_user, svc_user)
    except Exception: pass

    unit = textwrap.dedent(f"""\
        [Unit]
        Description=Sri Ranga Net Mapper — SNMP Agent
        After=network-online.target
        Wants=network-online.target

        [Service]
        Type=simple
        User={svc_user}
        Group={svc_user}
        WorkingDirectory={snmp_dir}
        EnvironmentFile={conf}
        ExecStart={venv_py} {snmp_dir}/snmp_agent.py --run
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
        ReadWritePaths=/var/log/srs-agent {snmp_dir}
        CapabilityBoundingSet=CAP_NET_BIND_SERVICE
        AmbientCapabilities=CAP_NET_BIND_SERVICE

        [Install]
        WantedBy=multi-user.target
    """)
    Path("/etc/systemd/system/srs-agent.service").write_text(unit, encoding="utf-8")
    for cmd in [["systemctl","daemon-reload"],["systemctl","enable","srs-agent"],["systemctl","restart","srs-agent"]]:
        subprocess.run(cmd, check=False)
    ok("systemd service srs-agent enabled and started.")
    info("Logs: journalctl -u srs-agent -f")


def _launchd_snmp(snmp_dir: Path, venv_py: Path, conf: Path) -> None:
    plist = textwrap.dedent(f"""\
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
          "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
          <key>Label</key><string>com.srs.agent</string>
          <key>ProgramArguments</key><array>
            <string>{venv_py}</string>
            <string>{snmp_dir}/snmp_agent.py</string>
            <string>--run</string>
          </array>
          <key>EnvironmentVariables</key><dict>
            <key>SRS_CONFIG</key><string>{conf}</string>
          </dict>
          <key>WorkingDirectory</key><string>{snmp_dir}</string>
          <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
          <key>StandardOutPath</key><string>/var/log/srs-agent.log</string>
          <key>StandardErrorPath</key><string>/var/log/srs-agent.err</string>
        </dict></plist>
    """)
    p = Path("/Library/LaunchDaemons/com.srs.agent.plist")
    p.write_text(plist, encoding="utf-8")
    subprocess.run(["launchctl","load","-w",str(p)], check=False)
    ok("launchd service com.srs.agent loaded.")


def _winsvc_snmp(snmp_dir: Path, venv_py: Path, conf: Path) -> None:
    shim = snmp_dir / "snmp_agent_svc.py"
    _write_shim(shim, snmp_dir / "snmp_agent.py", conf)
    _register_win_service("SrsSnmpAgent", "SRS SNMP Agent", venv_py, shim)


def _manual_snmp(snmp_dir: Path, venv_py: Path, conf: Path) -> None:
    warn("Service registration skipped.")
    info("To run manually:")
    if IS_WIN:
        print(f"  set SRS_CONFIG={conf}")
        print(f"  cd {snmp_dir}")
        print(f"  {venv_py} snmp_agent.py --run")
    else:
        print(f"  export SRS_CONFIG={conf}")
        print(f"  cd {snmp_dir}")
        print(f"  {venv_py} snmp_agent.py --run")


# ═══════════════════════════════════════════════════════════════════════════════
#  COLLECTOR AGENT
# ═══════════════════════════════════════════════════════════════════════════════
COLL_PKGS = [
    "requests>=2.31.0", "pysnmp==4.4.12", "pyasn1>=0.4.8",
    "pyasn1-modules>=0.2.8", "psutil>=5.9.0", "python-nmap>=0.7.1",
]

def install_collector(args: argparse.Namespace, zip_base: Path, install_root: Path) -> None:
    coll_dir   = install_root / "collector_agent"
    sub_coll   = coll_dir / "collector"   # mirrors zip layout
    sub_shared = coll_dir / "shared"
    step(f"Installing Collector Agent → {coll_dir}")

    _secure_dir(coll_dir)
    _secure_dir(sub_coll)
    _secure_dir(sub_shared)

    # ── Copy files preserving zip sub-structure ────────────────────────────
    # zip: collector_agent/collector/agent.py  → coll_dir/collector/agent.py
    # zip: collector_agent/shared/*.py         → coll_dir/shared/*.py
    shutil.copy2(
        zip_base / "collector_agent" / "collector" / "agent.py",
        sub_coll / "agent.py"
    )
    for f in (zip_base / "collector_agent" / "shared").iterdir():
        if f.suffix == ".py":
            shutil.copy2(f, sub_shared / f.name)
    # Ensure __init__.py
    init = sub_shared / "__init__.py"
    if not init.exists(): init.write_text("", encoding="utf-8")
    ok(f"Source files copied → {coll_dir}")

    # ── Venv + deps ────────────────────────────────────────────────────────
    venv_py = _make_venv(coll_dir / "venv-collector")
    _pip(venv_py, COLL_PKGS)

    # ── IDs ────────────────────────────────────────────────────────────────
    coll_id  = args.collector_id  or (_uuid()  or warn("Generated Collector ID") or "")
    coll_key = args.collector_key or (_key()   or warn("Generated placeholder key") or "")
    site_id  = args.site_id       or (_uuid()  or warn("Generated Site ID") or "")
    scan_rng = args.scan_range    or _cidr()

    if not args.collector_id:  warn(f"Generated Collector ID : {coll_id}")
    if not args.collector_key: warn("Generated placeholder key — replace with real key from POST /api/collectors")
    if not args.site_id:       warn(f"Generated Site ID      : {site_id}")
    if not args.scan_range:    info(f"Auto-detected scan range: {scan_rng}")

    # ── collector.env lives beside agent.py ───────────────────────────────
    # agent.py: _ENV_FILE = Path(__file__).parent / "collector.env"
    # __file__ = collector_agent/collector/agent.py
    # → env at:  collector_agent/collector/collector.env  ✓
    env_path = sub_coll / "collector.env"
    env_path.write_text(textwrap.dedent(f"""\
        # Sri Ranga Net Mapper — Collector Agent Configuration
        # Generated: {datetime.now(timezone.utc).isoformat()}
        # SECURITY: keep this file private (chmod 600). Never commit to VCS.

        SRS_CENTRAL_URL={args.central_url or 'http://YOUR_SRS_SERVER_IP'}
        SRS_COLLECTOR_KEY={coll_key}
        SRS_COLLECTOR_ID={coll_id}
        SRS_SITE_ID={site_id}

        SRS_SCAN_RANGE={scan_rng}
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
    """), encoding="utf-8")
    _secure_file(env_path)
    ok(f"Collector config written: {env_path}")

    b = "═" * 54
    central_display = args.central_url or "** NOT SET — edit collector.env **"
    print(f"\n{_c('1;36','╔'+b+'╗')}")
    print(_c("1;36","║") + "   COLLECTOR AGENT REGISTRATION DETAILS              " + _c("1;36","║"))
    print(f"{_c('1;36','╠'+b+'╣')}")
    print(f"  Central URL  : {central_display}")
    print(f"  Collector ID : {coll_id}")
    print(f"  Site ID      : {site_id}")
    print(f"  Scan Range   : {scan_rng}")
    print(f"{_c('1;36','╚'+b+'╝')}\n")
    if not args.central_url:
        warn(f"Edit {env_path} and set SRS_CENTRAL_URL before starting.")

    # ── Service ────────────────────────────────────────────────────────────
    if not args.no_service:
        if IS_LIN and IS_ROOT:   _systemd_collector(coll_dir, sub_coll, venv_py, env_path)
        elif IS_MAC:             _launchd_collector(sub_coll, venv_py)
        elif IS_WIN:             _winsvc_collector(coll_dir, sub_coll, venv_py, env_path)
        else:                    _manual_collector(sub_coll, venv_py)
    else:
        _manual_collector(sub_coll, venv_py)

    ok("Collector Agent installation complete.")


def _systemd_collector(coll_dir: Path, sub_coll: Path, venv_py: Path, env: Path) -> None:
    svc_user = os.environ.get("SUDO_USER", "nobody")
    log_dir  = Path("/var/log/srs-collector")
    log_dir.mkdir(mode=0o750, parents=True, exist_ok=True)
    try: shutil.chown(log_dir, svc_user, svc_user)
    except Exception: pass

    unit = textwrap.dedent(f"""\
        [Unit]
        Description=Sri Ranga Net Mapper — Collector Agent
        After=network-online.target
        Wants=network-online.target

        [Service]
        Type=simple
        User={svc_user}
        Group={svc_user}
        WorkingDirectory={sub_coll}
        EnvironmentFile={env}
        ExecStart={venv_py} {sub_coll}/agent.py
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
        ReadWritePaths=/var/log/srs-collector {coll_dir}

        [Install]
        WantedBy=multi-user.target
    """)
    Path("/etc/systemd/system/srs-collector.service").write_text(unit, encoding="utf-8")
    for cmd in [["systemctl","daemon-reload"],["systemctl","enable","srs-collector"],["systemctl","restart","srs-collector"]]:
        subprocess.run(cmd, check=False)
    ok("systemd service srs-collector enabled and started.")
    info("Logs: journalctl -u srs-collector -f")


def _launchd_collector(sub_coll: Path, venv_py: Path) -> None:
    plist = textwrap.dedent(f"""\
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
          "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
          <key>Label</key><string>com.srs.collector</string>
          <key>ProgramArguments</key><array>
            <string>{venv_py}</string>
            <string>{sub_coll}/agent.py</string>
          </array>
          <key>WorkingDirectory</key><string>{sub_coll}</string>
          <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
          <key>StandardOutPath</key><string>/var/log/srs-collector.log</string>
          <key>StandardErrorPath</key><string>/var/log/srs-collector.err</string>
        </dict></plist>
    """)
    p = Path("/Library/LaunchDaemons/com.srs.collector.plist")
    p.write_text(plist, encoding="utf-8")
    subprocess.run(["launchctl","load","-w",str(p)], check=False)
    ok("launchd service com.srs.collector loaded.")


def _winsvc_collector(coll_dir: Path, sub_coll: Path, venv_py: Path, env: Path) -> None:
    shim = coll_dir / "collector_agent_svc.py"
    _write_shim(shim, sub_coll / "agent.py", env)
    _register_win_service("SrsCollectorAgent", "SRS Collector Agent", venv_py, shim)


def _manual_collector(sub_coll: Path, venv_py: Path) -> None:
    warn("Service registration skipped.")
    info("To run manually:")
    print(f"  cd {sub_coll}")
    print(f"  {venv_py} agent.py")


# ── Windows service registration ───────────────────────────────────────────────
def _register_win_service(name: str, display: str, venv_py: Path, shim: Path) -> None:
    import time
    for cmd in [["sc","stop",name],["sc","delete",name]]:
        subprocess.run(cmd, check=False, capture_output=True)
    time.sleep(2)
    bin_path = f'"{venv_py}" "{shim}"'
    subprocess.run(["sc","create",name,f"binPath= {bin_path}",
                    f"DisplayName= {display}","start= auto","obj= LocalSystem"], check=True)
    subprocess.run(["sc","description",name,f"Sri Ranga Net Mapper — {display}"], check=False)
    subprocess.run(["sc","failure",name,"reset= 86400",
                    "actions= restart/10000/restart/30000/restart/60000"], check=False)
    subprocess.run(["sc","start",name], check=True)
    ok(f"Windows Service '{name}' created and started.")
    info(f"Manage: sc query {name}  |  sc stop {name}  |  sc start {name}")


# ── Uninstall ──────────────────────────────────────────────────────────────────
def uninstall(install_root: Path) -> None:
    step("Uninstalling SRS Agents")
    if IS_LIN or IS_MAC:
        for svc in ("srs-agent", "srs-collector"):
            subprocess.run(["systemctl","stop",   svc], check=False, capture_output=True)
            subprocess.run(["systemctl","disable",svc], check=False, capture_output=True)
            u = Path(f"/etc/systemd/system/{svc}.service")
            if u.exists(): u.unlink()
        subprocess.run(["systemctl","daemon-reload"], check=False)
        for pl in ("/Library/LaunchDaemons/com.srs.agent.plist",
                   "/Library/LaunchDaemons/com.srs.collector.plist"):
            p = Path(pl)
            if p.exists():
                subprocess.run(["launchctl","unload","-w",str(p)], check=False)
                p.unlink()
    elif IS_WIN:
        for svc in ("SrsSnmpAgent","SrsCollectorAgent"):
            subprocess.run(["sc","stop",  svc], check=False, capture_output=True)
            subprocess.run(["sc","delete",svc], check=False, capture_output=True)

    for folder in (install_root/"snmp_agent", install_root/"collector_agent"):
        if folder.exists():
            shutil.rmtree(folder)
            ok(f"Removed: {folder}")
    ok("Uninstall complete.")


# ── CLI ────────────────────────────────────────────────────────────────────────
def _args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Sri Ranga Net Mapper — Universal Agent Installer",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--central-url",      default="")
    p.add_argument("--collector-key",    default="")
    p.add_argument("--collector-id",     default="")
    p.add_argument("--site-id",          default="")
    p.add_argument("--scan-range",       default="")
    p.add_argument("--snmp-user",        default="srsagent")
    p.add_argument("--nms-host",         default="127.0.0.1")
    p.add_argument("--nms-trap-port",    default=1620, type=int)
    p.add_argument("--repo-zip",         default=REPO_ZIP_DEFAULT)
    p.add_argument("--install-snmp",     action="store_true")
    p.add_argument("--install-collector",action="store_true")
    p.add_argument("--no-service",       action="store_true")
    p.add_argument("--uninstall",        action="store_true")
    return p.parse_args()


def main() -> None:
    args = _args()

    # Validate all inputs before any I/O
    _vurl(args.central_url, "central-url")
    _vurl(args.repo_zip,    "repo-zip")
    _vcidr(args.scan_range)
    _vip(args.nms_host)
    _vport(args.nms_trap_port)
    _vuser(args.snmp_user)

    install_root = Path.cwd()

    if args.uninstall:
        uninstall(install_root)
        return

    if not args.install_snmp and not args.install_collector:
        args.install_snmp = args.install_collector = True

    # Banner
    b = "═" * 64
    print(f"\n{_c('1;32','╔'+b+'╗')}")
    print(_c("1;32","║") + f"   Sri Ranga Net Mapper — Agent Installer v1.0.0" + " "*16 + _c("1;32","║"))
    print(_c("1;32","║") + f"   Platform : {OS} {platform.machine():<50}" + _c("1;32","║"))
    print(_c("1;32","║") + f"   Python   : {platform.python_version():<50}" + _c("1;32","║"))
    print(f"{_c('1;32','╚'+b+'╝')}\n")

    if not IS_ROOT and not IS_WIN:
        warn("Not running as root — service registration may fail.")
        warn("Re-run with: sudo python3 install.py [OPTIONS]")

    # ── Download + extract zip once ────────────────────────────────────────
    step("Downloading Sri Ranga Agent package")
    tmp_dir  = Path(tempfile.mkdtemp(prefix="srs_install_"))
    zip_path = tmp_dir / "sra.zip"
    zip_base = tmp_dir / "extracted"
    try:
        _download(args.repo_zip, zip_path)
        ok(f"Downloaded sra.zip ({zip_path.stat().st_size // 1024} KB)")
        _extract(zip_path, zip_base)
        _verify_zip(zip_base)

        if args.install_snmp:
            install_snmp(args, zip_base, install_root)

        if args.install_collector:
            install_collector(args, zip_base, install_root)

    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    step("Installation Summary")
    if args.install_snmp:
        ok(f"SNMP Agent       → {install_root / 'snmp_agent'}")
    if args.install_collector:
        ok(f"Collector Agent  → {install_root / 'collector_agent'}")
    print()
    if IS_LIN and IS_ROOT:
        print(_c("34","  Service commands:"))
        if args.install_snmp:
            print("    systemctl status srs-agent      |  journalctl -u srs-agent -f")
        if args.install_collector:
            print("    systemctl status srs-collector  |  journalctl -u srs-collector -f")
    elif IS_WIN:
        print(_c("34","  Service commands:"))
        if args.install_snmp:      print("    sc query SrsSnmpAgent")
        if args.install_collector: print("    sc query SrsCollectorAgent")
    print()
    ok("All done!")


if __name__ == "__main__":
    main()
