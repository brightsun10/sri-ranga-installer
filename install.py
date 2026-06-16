#!/usr/bin/env python3
"""
Sri Ranga Net Mapper — Universal Agent Installer
=================================================
Single entry-point for ALL platforms: Linux, macOS, Windows.

Usage (any platform):
    python3 install.py [OPTIONS]

Options:
    --central-url URL       SRS central server URL
    --collector-key KEY     Pre-generated collector API key
    --collector-id  UUID    Pre-generated collector UUID
    --site-id       UUID    Site UUID
    --scan-range    CIDR    CIDR to scan (e.g. 192.168.1.0/24)
    --snmp-user     USER    SNMPv3 username (default: srsagent)
    --nms-host      IP      NMS / SRS server IP (default: 127.0.0.1)
    --nms-trap-port PORT    Trap receiver port (default: 1620)
    --github-repo   URL     Base raw GitHub URL
    --install-snmp          Install SNMP agent only
    --install-collector     Install Collector agent only
    --no-service            Skip service registration
    --uninstall             Remove agents and services
    --help                  Show this help

OWASP A03: all CLI inputs validated before use.
OWASP A02: secrets generated with secrets.token_urlsafe(); never logged.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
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
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.request import urlopen, Request
from urllib.error import URLError

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(message)s",
)
log = logging.getLogger("srs.installer")

# ── Platform detection ────────────────────────────────────────────────────────
OS      = platform.system()          # "Linux", "Darwin", "Windows"
IS_WIN  = OS == "Windows"
IS_MAC  = OS == "Darwin"
IS_LIN  = OS == "Linux"
IS_ROOT = (os.geteuid() == 0) if not IS_WIN else False

# ── ANSI colours (disabled on Windows unless ANSICON/WT) ─────────────────────
_USE_COLOUR = not IS_WIN or os.environ.get("WT_SESSION")
def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _USE_COLOUR else text

def step(msg: str)    -> None: print(_c("1;36", f"\n══ {msg} ══"))
def info(msg: str)    -> None: print(_c("34",   f"[INFO]  {msg}"))
def ok(msg: str)      -> None: print(_c("32",   f"[OK]    {msg}"))
def warn(msg: str)    -> None: print(_c("33",   f"[WARN]  {msg}"))
def error(msg: str)   -> None: print(_c("31",   f"[ERROR] {msg}"), file=sys.stderr)
def fatal(msg: str)   -> None: error(msg); sys.exit(1)

# ── Input validators (OWASP A03) ──────────────────────────────────────────────
def _validate_url(url: str) -> str:
    if url and not re.match(r'^https?://', url):
        fatal(f"Invalid URL: {url}")
    return url

def _validate_cidr(cidr: str) -> str:
    if cidr:
        try:
            ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            fatal(f"Invalid CIDR: {cidr}")
    return cidr

def _validate_ip(ip: str) -> str:
    if ip and ip != "127.0.0.1":
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            fatal(f"Invalid IP: {ip}")
    return ip

def _validate_port(port: int) -> int:
    if not (1 <= port <= 65535):
        fatal(f"Invalid port: {port}")
    return port

def _validate_username(user: str) -> str:
    if not re.match(r'^[a-zA-Z][a-zA-Z0-9_-]{2,31}$', user):
        fatal(f"Invalid SNMP username (alphanumeric, 3-32 chars): {user}")
    return user

# ── Secure generators (OWASP A02) ────────────────────────────────────────────
def _gen_key() -> str:
    return secrets.token_urlsafe(32)[:32]

def _gen_uuid() -> str:
    return str(uuid.uuid4())

# ── HTTP downloader ───────────────────────────────────────────────────────────
def _download(url: str, dest: Path, retries: int = 3) -> None:
    info(f"Downloading {dest.name}")
    _validate_url(url)    # OWASP A10: validate before any outbound call
    req = Request(url, headers={"User-Agent": "SRS-Installer/1.0"})
    last_err = None
    for attempt in range(1, retries + 1):
        try:
            with urlopen(req, timeout=60) as resp:
                dest.write_bytes(resp.read())
            return
        except URLError as e:
            last_err = e
            warn(f"Download attempt {attempt}/{retries} failed: {e}")
    fatal(f"Download failed after {retries} attempts: {url}\n{last_err}")

# ── Virtual environment ───────────────────────────────────────────────────────
def _create_venv(venv_dir: Path) -> Path:
    info(f"Creating virtual environment: {venv_dir}")
    subprocess.run([sys.executable, "-m", "venv", str(venv_dir)], check=True)
    if IS_WIN:
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"

def _pip_install(venv_py: Path, packages: list[str]) -> None:
    info("Installing Python dependencies")
    subprocess.run(
        [str(venv_py), "-m", "pip", "install", "--quiet", "--upgrade", "pip"],
        check=True,
    )
    subprocess.run(
        [str(venv_py), "-m", "pip", "install", "--quiet", *packages],
        check=True,
    )
    ok("Dependencies installed")

# ── File permission helpers ───────────────────────────────────────────────────
def _secure_file(path: Path) -> None:
    """Owner read/write only — OWASP A02."""
    if IS_WIN:
        try:
            import subprocess as _sp
            _sp.run(
                ["icacls", str(path), "/inheritance:r",
                 "/grant:r", f"{os.environ.get('USERNAME','User')}:(R,W)"],
                check=False, capture_output=True,
            )
        except Exception:
            pass
    else:
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)   # 0600

def _secure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if not IS_WIN:
        path.chmod(0o750)

# ── Auto-detect local CIDR ────────────────────────────────────────────────────
def _detect_cidr() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        parts = ip.split(".")
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    except Exception:
        return "192.168.1.0/24"

# ═══════════════════════════════════════════════════════════════════════════════
#  SNMP AGENT INSTALLER
# ═══════════════════════════════════════════════════════════════════════════════
class SnmpAgentInstaller:
    PACKAGES = [
        "pysnmp==4.4.12",
        "pyasn1>=0.4.8",
        "pyasn1-modules>=0.2.8",
        "pycryptodome>=3.15.0",
        "psutil>=5.9.0",
        "cryptography>=41.0.0",
    ]

    def __init__(self, args: argparse.Namespace, base_dir: Path, github_raw: str):
        self.args       = args
        self.snmp_dir   = base_dir / "snmp_agent"
        self.github_raw = github_raw

    def run(self) -> None:
        step(f"Installing SNMP Agent → {self.snmp_dir}")
        _secure_dir(self.snmp_dir)

        # Download source
        _download(f"{self.github_raw}/snmp_agent.py",             self.snmp_dir / "snmp_agent.py")
        _download(f"{self.github_raw}/snmp_agent_ipmib_patch.py", self.snmp_dir / "snmp_agent_ipmib_patch.py")

        # Venv + deps
        venv_py = _create_venv(self.snmp_dir / "venv-agent")
        _pip_install(venv_py, self.PACKAGES)

        # Generate credentials (OWASP A02)
        auth_key      = _gen_key()
        priv_key      = _gen_key()
        v2c_community = f"srs-{secrets.token_hex(4)}"

        # Config file
        conf_path = self._write_config(auth_key, priv_key, v2c_community)

        # Print credentials box — once only
        self._print_credentials(auth_key, priv_key, v2c_community)

        # Service registration
        if not self.args.no_service:
            self._register_service(venv_py, conf_path)
        else:
            self._print_manual_run(venv_py, conf_path)

        ok("SNMP Agent installation complete.")
        return venv_py, conf_path

    def _write_config(self, auth_key: str, priv_key: str, community: str) -> Path:
        # Prefer /etc/srs-agent on Linux/root, else write beside the script
        if IS_LIN and IS_ROOT:
            conf_dir = Path("/etc/srs-agent")
            conf_dir.mkdir(mode=0o750, parents=True, exist_ok=True)
            conf_path = conf_dir / "agent.conf"
        else:
            conf_path = self.snmp_dir / "agent.conf"
            if not IS_LIN:
                info(f"Config will be written to: {conf_path}")

        conf_path.write_text(textwrap.dedent(f"""\
            # Sri Ranga Net Mapper — SNMP Agent Configuration
            # Generated: {datetime.now(timezone.utc).isoformat()}
            # OWASP: restrict SRS_ALLOWED_MANAGERS to your NMS IP(s) in production!

            SRS_BIND_IP=0.0.0.0
            SRS_SNMP_PORT=161
            SRS_SNMP_V3_USER={self.args.snmp_user}
            SRS_SNMP_V3_AUTH_KEY={auth_key}
            SRS_SNMP_V3_PRIV_KEY={priv_key}
            SRS_SNMP_V3_AUTH_PROTO=SHA
            SRS_SNMP_V3_PRIV_PROTO=AES128
            SRS_ALLOW_V2C=true
            SRS_V2C_COMMUNITY={community}
            SRS_ALLOWED_MANAGERS=
            SRS_NMS_HOST={self.args.nms_host}
            SRS_NMS_TRAP_PORT={self.args.nms_trap_port}
            SRS_LOG_LEVEL=INFO
            SRS_POLL_INTERVAL=10
            SRS_CONFIG={conf_path}
        """), encoding="utf-8")
        _secure_file(conf_path)
        ok(f"Config written: {conf_path}")
        return conf_path

    def _print_credentials(self, auth_key: str, priv_key: str, community: str) -> None:
        border = "═" * 54
        print(f"\n{_c('1;33', '╔' + border + '╗')}")
        print(_c("1;33", "║") + "   SNMP AGENT CREDENTIALS — SAVE THESE NOW!          " + _c("1;33", "║"))
        print(f"{_c('1;33', '╠' + border + '╣')}")
        print(f"  SNMPv3 User  : {self.args.snmp_user}")
        print(f"  Auth Key     : {auth_key}")
        print(f"  Priv Key     : {priv_key}")
        print(f"  v2c Community: {community}")
        print(f"  Auth Proto   : SHA")
        print(f"  Priv Proto   : AES128")
        print(f"{_c('1;33', '╚' + border + '╝')}\n")
        warn("Register these in SRS via: POST /snmp/config/<device-ip>")

    def _register_service(self, venv_py: Path, conf_path: Path) -> None:
        if IS_LIN and IS_ROOT:
            self._systemd_service(venv_py, conf_path)
        elif IS_MAC:
            self._launchd_service(venv_py, conf_path)
        elif IS_WIN:
            self._windows_service(venv_py, conf_path)
        else:
            warn("Service auto-registration not supported — run manually.")
            self._print_manual_run(venv_py, conf_path)

    def _systemd_service(self, venv_py: Path, conf_path: Path) -> None:
        log_dir = Path("/var/log/srs-agent")
        log_dir.mkdir(mode=0o750, parents=True, exist_ok=True)
        svc_user = os.environ.get("SUDO_USER", "nobody")
        unit = textwrap.dedent(f"""\
            [Unit]
            Description=Sri Ranga Net Mapper — SNMP Agent
            After=network-online.target
            Wants=network-online.target

            [Service]
            Type=simple
            User={svc_user}
            Group={svc_user}
            WorkingDirectory={self.snmp_dir}
            EnvironmentFile={conf_path}
            ExecStart={venv_py} {self.snmp_dir}/snmp_agent.py --run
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
            ReadWritePaths=/var/log/srs-agent {self.snmp_dir}
            CapabilityBoundingSet=CAP_NET_BIND_SERVICE
            AmbientCapabilities=CAP_NET_BIND_SERVICE

            [Install]
            WantedBy=multi-user.target
        """)
        unit_path = Path("/etc/systemd/system/srs-agent.service")
        unit_path.write_text(unit, encoding="utf-8")
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        subprocess.run(["systemctl", "enable", "srs-agent"], check=False)
        subprocess.run(["systemctl", "restart", "srs-agent"], check=False)
        ok("systemd service srs-agent enabled and started.")
        info("Logs: journalctl -u srs-agent -f")

    def _launchd_service(self, venv_py: Path, conf_path: Path) -> None:
        plist = textwrap.dedent(f"""\
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
              "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0"><dict>
              <key>Label</key><string>com.srs.agent</string>
              <key>ProgramArguments</key><array>
                <string>{venv_py}</string>
                <string>{self.snmp_dir}/snmp_agent.py</string>
                <string>--run</string>
              </array>
              <key>EnvironmentVariables</key><dict>
                <key>SRS_CONFIG</key><string>{conf_path}</string>
              </dict>
              <key>WorkingDirectory</key><string>{self.snmp_dir}</string>
              <key>RunAtLoad</key><true/>
              <key>KeepAlive</key><true/>
              <key>StandardOutPath</key><string>/var/log/srs-agent.log</string>
              <key>StandardErrorPath</key><string>/var/log/srs-agent.err</string>
            </dict></plist>
        """)
        plist_path = Path("/Library/LaunchDaemons/com.srs.agent.plist")
        plist_path.write_text(plist, encoding="utf-8")
        subprocess.run(["launchctl", "load", "-w", str(plist_path)], check=False)
        ok("launchd service com.srs.agent loaded.")

    def _windows_service(self, venv_py: Path, conf_path: Path) -> None:
        wrapper = self.snmp_dir / "snmp_agent_svc.py"
        _write_service_wrapper(wrapper, self.snmp_dir / "snmp_agent.py", conf_path)
        _register_windows_service("SrsSnmpAgent", "SRS SNMP Agent", venv_py, wrapper)

    def _print_manual_run(self, venv_py: Path, conf_path: Path) -> None:
        warn("Service registration skipped.")
        info("To run manually:")
        if IS_WIN:
            print(f"  set SRS_CONFIG={conf_path}")
            print(f"  cd {self.snmp_dir}")
            print(f"  {venv_py} snmp_agent.py --run")
        else:
            print(f"  export SRS_CONFIG={conf_path}")
            print(f"  cd {self.snmp_dir}")
            print(f"  {venv_py} snmp_agent.py --run")


# ═══════════════════════════════════════════════════════════════════════════════
#  COLLECTOR AGENT INSTALLER
# ═══════════════════════════════════════════════════════════════════════════════
class CollectorAgentInstaller:
    PACKAGES = [
        "requests>=2.31.0",
        "pysnmp==4.4.12",
        "pyasn1>=0.4.8",
        "pyasn1-modules>=0.2.8",
        "psutil>=5.9.0",
        "python-nmap>=0.7.1",
    ]

    def __init__(self, args: argparse.Namespace, base_dir: Path, github_raw: str):
        self.args          = args
        self.collector_dir = base_dir / "collector_agent"
        self.shared_dir    = self.collector_dir / "shared"
        self.github_raw    = github_raw

    def run(self) -> None:
        step(f"Installing Collector Agent → {self.collector_dir}")
        _secure_dir(self.collector_dir)
        _secure_dir(self.shared_dir)

        # Source files
        _download(f"{self.github_raw}/collector/agent.py",  self.collector_dir / "agent.py")
        _download(f"{self.github_raw}/shared/scanning.py",  self.shared_dir    / "scanning.py")
        _download(f"{self.github_raw}/shared/snmp.py",      self.shared_dir    / "snmp.py")
        _download(f"{self.github_raw}/shared/syslog.py",    self.shared_dir    / "syslog.py")
        _download(f"{self.github_raw}/shared/traps.py",     self.shared_dir    / "traps.py")
        _download(f"{self.github_raw}/shared/topology.py",  self.shared_dir    / "topology.py")
        (self.shared_dir / "__init__.py").write_text("", encoding="utf-8")

        # Venv + deps
        venv_py = _create_venv(self.collector_dir / "venv-collector")
        _pip_install(venv_py, self.PACKAGES)

        # IDs
        collector_id  = self.args.collector_id  or _gen_uuid()
        collector_key = self.args.collector_key or _gen_key()
        site_id       = self.args.site_id       or _gen_uuid()
        scan_range    = self.args.scan_range     or _detect_cidr()

        if not self.args.collector_id:
            warn(f"No --collector-id supplied; generated: {collector_id}")
        if not self.args.collector_key:
            warn("No --collector-key supplied — replace with the real key from POST /api/collectors.")
        if not self.args.site_id:
            warn(f"No --site-id supplied; generated: {site_id}")
        if not self.args.scan_range:
            info(f"Auto-detected scan range: {scan_range}")

        env_path = self._write_env(collector_id, collector_key, site_id, scan_range)
        self._print_summary(collector_id, site_id, scan_range)

        if not self.args.no_service:
            self._register_service(venv_py, env_path)
        else:
            self._print_manual_run(venv_py)

        ok("Collector Agent installation complete.")

    def _write_env(self, coll_id: str, coll_key: str, site_id: str, scan_range: str) -> Path:
        env_path = self.collector_dir / "collector.env"
        env_path.write_text(textwrap.dedent(f"""\
            # Sri Ranga Net Mapper — Collector Agent Configuration
            # Generated: {datetime.now(timezone.utc).isoformat()}
            # SECURITY: keep this file private (chmod 600). Never commit to VCS.

            SRS_CENTRAL_URL={self.args.central_url or 'http://YOUR_SRS_SERVER_IP'}
            SRS_COLLECTOR_KEY={coll_key}
            SRS_COLLECTOR_ID={coll_id}
            SRS_SITE_ID={site_id}

            SRS_SCAN_RANGE={scan_range}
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
        return env_path

    def _print_summary(self, coll_id: str, site_id: str, scan_range: str) -> None:
        border = "═" * 54
        central = self.args.central_url or "** NOT SET — edit collector.env **"
        print(f"\n{_c('1;36', '╔' + border + '╗')}")
        print(_c("1;36", "║") + "   COLLECTOR AGENT REGISTRATION DETAILS              " + _c("1;36", "║"))
        print(f"{_c('1;36', '╠' + border + '╣')}")
        print(f"  Central URL  : {central}")
        print(f"  Collector ID : {coll_id}")
        print(f"  Site ID      : {site_id}")
        print(f"  Scan Range   : {scan_range}")
        print(f"{_c('1;36', '╚' + border + '╝')}\n")
        if not self.args.central_url:
            warn(f"Edit {self.collector_dir / 'collector.env'} and set SRS_CENTRAL_URL.")

    def _register_service(self, venv_py: Path, env_path: Path) -> None:
        if IS_LIN and IS_ROOT:
            self._systemd_service(venv_py, env_path)
        elif IS_MAC:
            self._launchd_service(venv_py, env_path)
        elif IS_WIN:
            self._windows_service(venv_py, env_path)
        else:
            warn("Service auto-registration not supported — run manually.")
            self._print_manual_run(venv_py)

    def _systemd_service(self, venv_py: Path, env_path: Path) -> None:
        log_dir = Path("/var/log/srs-collector")
        log_dir.mkdir(mode=0o750, parents=True, exist_ok=True)
        svc_user = os.environ.get("SUDO_USER", "nobody")
        unit = textwrap.dedent(f"""\
            [Unit]
            Description=Sri Ranga Net Mapper — Collector Agent
            After=network-online.target
            Wants=network-online.target

            [Service]
            Type=simple
            User={svc_user}
            Group={svc_user}
            WorkingDirectory={self.collector_dir}
            EnvironmentFile={env_path}
            ExecStart={venv_py} {self.collector_dir}/agent.py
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
            ReadWritePaths=/var/log/srs-collector {self.collector_dir}

            [Install]
            WantedBy=multi-user.target
        """)
        unit_path = Path("/etc/systemd/system/srs-collector.service")
        unit_path.write_text(unit, encoding="utf-8")
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        subprocess.run(["systemctl", "enable", "srs-collector"], check=False)
        subprocess.run(["systemctl", "restart", "srs-collector"], check=False)
        ok("systemd service srs-collector enabled and started.")
        info("Logs: journalctl -u srs-collector -f")

    def _launchd_service(self, venv_py: Path, env_path: Path) -> None:
        plist = textwrap.dedent(f"""\
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
              "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0"><dict>
              <key>Label</key><string>com.srs.collector</string>
              <key>ProgramArguments</key><array>
                <string>{venv_py}</string>
                <string>{self.collector_dir}/agent.py</string>
              </array>
              <key>WorkingDirectory</key><string>{self.collector_dir}</string>
              <key>RunAtLoad</key><true/>
              <key>KeepAlive</key><true/>
              <key>StandardOutPath</key><string>/var/log/srs-collector.log</string>
              <key>StandardErrorPath</key><string>/var/log/srs-collector.err</string>
            </dict></plist>
        """)
        plist_path = Path("/Library/LaunchDaemons/com.srs.collector.plist")
        plist_path.write_text(plist, encoding="utf-8")
        subprocess.run(["launchctl", "load", "-w", str(plist_path)], check=False)
        ok("launchd service com.srs.collector loaded.")

    def _windows_service(self, venv_py: Path, env_path: Path) -> None:
        wrapper = self.collector_dir / "collector_agent_svc.py"
        _write_service_wrapper(wrapper, self.collector_dir / "agent.py", env_path)
        _register_windows_service("SrsCollectorAgent", "SRS Collector Agent", venv_py, wrapper)

    def _print_manual_run(self, venv_py: Path) -> None:
        warn("Service registration skipped.")
        info("To run manually:")
        if IS_WIN:
            print(f"  cd {self.collector_dir}")
            print(f"  {venv_py} agent.py")
        else:
            print(f"  cd {self.collector_dir}")
            print(f"  {venv_py} agent.py")


# ── Windows service helpers ───────────────────────────────────────────────────
def _write_service_wrapper(wrapper_path: Path, script_path: Path, env_file: Path) -> None:
    """Write a small Python shim that loads collector.env then exec's the agent."""
    wrapper_path.write_text(textwrap.dedent(f"""\
        # Auto-generated service wrapper — do not edit manually
        import os, sys, pathlib

        _env = pathlib.Path(r'{env_file}')
        if _env.exists():
            for _line in _env.read_text(encoding='utf-8').splitlines():
                _line = _line.strip()
                if _line and not _line.startswith('#') and '=' in _line:
                    _k, _, _v = _line.partition('=')
                    os.environ.setdefault(_k.strip(), _v.strip())

        sys.path.insert(0, str(pathlib.Path(r'{script_path}').parent.parent))
        exec(open(r'{script_path}', encoding='utf-8').read())
    """), encoding="utf-8")

def _register_windows_service(name: str, display: str, venv_py: Path, wrapper: Path) -> None:
    try:
        subprocess.run(
            ["sc", "stop", name],
            check=False, capture_output=True,
        )
        subprocess.run(
            ["sc", "delete", name],
            check=False, capture_output=True,
        )
        import time; time.sleep(2)

        bin_path = f'"{venv_py}" "{wrapper}"'
        subprocess.run(
            ["sc", "create", name,
             f"binPath= {bin_path}",
             f"DisplayName= {display}",
             "start= auto", "obj= LocalSystem"],
            check=True,
        )
        subprocess.run(
            ["sc", "description", name, f"Sri Ranga Net Mapper — {display}"],
            check=False,
        )
        subprocess.run(
            ["sc", "failure", name,
             "reset= 86400",
             "actions= restart/10000/restart/30000/restart/60000"],
            check=False,
        )
        subprocess.run(["sc", "start", name], check=True)
        ok(f"Windows Service '{name}' created and started.")
        info(f"Manage: sc query {name}  |  sc stop {name}  |  sc start {name}")
    except Exception as e:
        warn(f"Service registration failed: {e}")
        warn("Install manually or run without --no-service as Administrator.")


# ═══════════════════════════════════════════════════════════════════════════════
#  UNINSTALLER
# ═══════════════════════════════════════════════════════════════════════════════
def _uninstall(base_dir: Path) -> None:
    step("Uninstalling SRS Agents")
    if IS_LIN or IS_MAC:
        for svc in ("srs-agent", "srs-collector"):
            subprocess.run(["systemctl", "stop",    svc], check=False, capture_output=True)
            subprocess.run(["systemctl", "disable", svc], check=False, capture_output=True)
            unit = Path(f"/etc/systemd/system/{svc}.service")
            if unit.exists(): unit.unlink()
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        for plist in ("/Library/LaunchDaemons/com.srs.agent.plist",
                      "/Library/LaunchDaemons/com.srs.collector.plist"):
            p = Path(plist)
            if p.exists():
                subprocess.run(["launchctl", "unload", "-w", str(p)], check=False)
                p.unlink()
    elif IS_WIN:
        for svc in ("SrsSnmpAgent", "SrsCollectorAgent"):
            subprocess.run(["sc", "stop", svc],   check=False, capture_output=True)
            subprocess.run(["sc", "delete", svc], check=False, capture_output=True)

    for folder in (base_dir / "snmp_agent", base_dir / "collector_agent"):
        if folder.exists():
            shutil.rmtree(folder)
            ok(f"Removed: {folder}")

    ok("Uninstall complete.")


# ═══════════════════════════════════════════════════════════════════════════════
#  CLI
# ═══════════════════════════════════════════════════════════════════════════════
def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Sri Ranga Net Mapper — Universal Agent Installer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              # Install both agents with SRS server at 192.168.1.10
              python3 install.py --central-url http://192.168.1.10 --scan-range 192.168.1.0/24

              # Install SNMP agent only
              python3 install.py --install-snmp

              # Install collector only, pre-registered
              python3 install.py --install-collector \\
                --central-url https://srs.example.com \\
                --collector-key <key> --collector-id <uuid> --site-id <uuid>

              # Uninstall everything
              python3 install.py --uninstall
        """),
    )
    p.add_argument("--central-url",      default="",           metavar="URL")
    p.add_argument("--collector-key",    default="",           metavar="KEY")
    p.add_argument("--collector-id",     default="",           metavar="UUID")
    p.add_argument("--site-id",          default="",           metavar="UUID")
    p.add_argument("--scan-range",       default="",           metavar="CIDR")
    p.add_argument("--snmp-user",        default="srsagent",   metavar="USER")
    p.add_argument("--nms-host",         default="127.0.0.1",  metavar="IP")
    p.add_argument("--nms-trap-port",    default=1620,         metavar="PORT", type=int)
    p.add_argument("--github-repo",
                   default="https://raw.githubusercontent.com/YOUR_ORG/YOUR_REPO/main",
                   metavar="URL")
    p.add_argument("--install-snmp",      action="store_true")
    p.add_argument("--install-collector", action="store_true")
    p.add_argument("--no-service",        action="store_true")
    p.add_argument("--uninstall",         action="store_true")
    return p


def main() -> None:
    args = _build_parser().parse_args()

    # Validate inputs (OWASP A03)
    _validate_url(args.central_url)
    _validate_cidr(args.scan_range)
    _validate_ip(args.nms_host)
    _validate_port(args.nms_trap_port)
    _validate_username(args.snmp_user)

    # Default: install both
    if not args.install_snmp and not args.install_collector and not args.uninstall:
        args.install_snmp      = True
        args.install_collector = True

    base_dir    = Path.cwd()
    github_raw  = args.github_repo.rstrip("/")

    print()
    border = "═" * 62
    print(_c("1;32", f"╔{border}╗"))
    print(_c("1;32", f"║   Sri Ranga Net Mapper — Agent Installer v1.0.0" + " " * 13 + "║"))
    print(_c("1;32", f"║   Platform: {OS} {platform.machine()}" + " " * (49 - len(OS) - len(platform.machine())) + "║"))
    print(_c("1;32", f"║   Python  : {platform.python_version()}" + " " * (49 - len(platform.python_version())) + "║"))
    print(_c("1;32", f"╚{border}╝"))
    print()

    if not IS_ROOT and not IS_WIN:
        warn("Not running as root. Service registration and port 161 may require sudo.")
        warn("Re-run with: sudo python3 install.py [OPTIONS]")

    if args.uninstall:
        _uninstall(base_dir)
        return

    if args.install_snmp:
        SnmpAgentInstaller(args, base_dir, github_raw).run()

    if args.install_collector:
        CollectorAgentInstaller(args, base_dir, github_raw).run()

    step("Installation Summary")
    if args.install_snmp:
        ok(f"SNMP Agent       → {base_dir / 'snmp_agent'}")
    if args.install_collector:
        ok(f"Collector Agent  → {base_dir / 'collector_agent'}")

    print()
    if IS_LIN and IS_ROOT:
        print(_c("34", "  Service management:"))
        if args.install_snmp:
            print("    systemctl status srs-agent")
            print("    journalctl -u srs-agent -f")
        if args.install_collector:
            print("    systemctl status srs-collector")
            print("    journalctl -u srs-collector -f")
    elif IS_WIN:
        print(_c("34", "  Service management:"))
        if args.install_snmp:      print("    Get-Service SrsSnmpAgent | Format-List")
        if args.install_collector: print("    Get-Service SrsCollectorAgent | Format-List")

    print()
    ok("All done!")


if __name__ == "__main__":
    main()
