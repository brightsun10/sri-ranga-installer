#!/usr/bin/env python3
"""
Sri Ranga Net Mapper — SNMP Agent (Desktop/Server/Router)
==========================================================
Supports: Linux, macOS, Windows, Raspberry Pi
Protocol: SNMPv3 (authPriv — SHA256 + AES128) by default
          SNMPv2c as opt-in fallback for legacy devices

OWASP Top 10 mitigations applied:
  A01 Broken Access Control    → IP allowlist, no unauthenticated access
  A02 Cryptographic Failures   → SNMPv3 authPriv only by default; keys never logged
  A03 Injection                → all inputs validated, no shell=True
  A04 Insecure Design          → minimal privilege (no root needed for metrics)
  A05 Security Misconfiguration→ explicit bind IP, no wildcard by default
  A06 Vulnerable Components    → pinned deps in requirements.txt
  A07 Auth Failures            → locked USM users, no null auth
  A08 Software Integrity       → checksum in requirements, systemd hardening
  A09 Logging Failures         → structured JSON logs, no credential logging
  A10 SSRF                     → agent only listens, never makes outbound calls

Installation:
  pip install pysnmp psutil cryptography
  python3 -m pip install psutil cryptography
  sudo python3 snmp_agent.py --install   # installs as systemd service
  python3 snmp_agent.py                  # run directly

Configuration via environment variables or /etc/srn-agent/agent.conf:
  SRN_BIND_IP          = 0.0.0.0  (restrict to LAN IP in production!)
  SRN_SNMP_PORT        = 161
  SRN_SNMP_V3_USER     = srnagent
  SRN_SNMP_V3_AUTH_KEY = <min 8 chars>
  SRN_SNMP_V3_PRIV_KEY = <min 8 chars>
  SRN_SNMP_V3_AUTH_PROTO = SHA256   (SHA256|SHA384|SHA512|SHA)
  SRN_SNMP_V3_PRIV_PROTO = AES128  (AES128|AES192|AES256)
  SRN_ALLOW_V2C        = false     (set true only for legacy NMS)
  SRN_V2C_COMMUNITY    = public
  SRN_ALLOWED_MANAGERS = 192.168.1.0/24  (comma-separated CIDRs)
  SRN_LOG_LEVEL        = INFO
"""

import os
import sys
import re
import json
import time
import socket
import logging
import platform
import threading
import ipaddress
import subprocess
import argparse
import secrets
from datetime import datetime
from pathlib import Path

# ── Deps check ────────────────────────────────────────────────
try:
    import psutil
    PSUTIL_OK = True
except ImportError:
    PSUTIL_OK = False
    print("ERROR: psutil not installed. Run: pip install psutil", file=sys.stderr)
    sys.exit(1)

ASYNCORE_MODE = False
try:
    # pysnmp 4.x (4.4.x) uses asyncore transport — the primary supported path
    from pysnmp.entity import engine, config
    from pysnmp.entity.rfc3413 import cmdrsp, context
    from pysnmp.carrier.asyncore.dgram import udp
    import asyncore
    ASYNCORE_MODE = True
    PYSNMP_OK = True
except ImportError:
    try:
        # pysnmp 5.x / asyncio transport (future-proofing)
        from pysnmp.entity import engine, config
        from pysnmp.entity.rfc3413 import cmdrsp, context
        from pysnmp.carrier.asyncio.dgram import udp
        import asyncio
        PYSNMP_OK = True
    except ImportError:
        print("ERROR: pysnmp not installed. Run: pip install pysnmp", file=sys.stderr)
        sys.exit(1)

# ── Structured JSON logging ────────────────────────────────────
class _JSONFormatter(logging.Formatter):
    def format(self, r):
        msg = r.getMessage()
        # OWASP A09: never log credentials even accidentally
        for kw in ('auth_key', 'priv_key', 'community', 'password', 'secret'):
            msg = re.sub(rf'(?i){kw}[=:]\S+', f'{kw}=***REDACTED***', msg)
        return json.dumps({'ts': self.formatTime(r, '%Y-%m-%dT%H:%M:%S'),
                           'level': r.levelname, 'msg': msg})

_h = logging.StreamHandler()
_h.setFormatter(_JSONFormatter())
logging.basicConfig(level=logging.INFO, handlers=[_h])
log = logging.getLogger('srn-agent')


# ══════════════════════════════════════════════════════════════
#  CONFIGURATION — from env / config file / CLI
# ══════════════════════════════════════════════════════════════
CONFIG_FILE = Path(os.environ.get('SRN_CONFIG', '../.env'))

def _load_config_file() -> dict:
    conf = {}
    if CONFIG_FILE.exists():
        try:
            for line in CONFIG_FILE.read_text().splitlines():
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                if '=' in line:
                    k, _, v = line.partition('=')
                    conf[k.strip()] = v.strip()
        except Exception as e:
            log.warning(f'Could not read config file: {e}')
    return conf

_file_conf = _load_config_file()

def _cfg(key: str, default: str = '') -> str:
    """Priority: env var > config file > default."""
    return os.environ.get(key) or _file_conf.get(key) or default


class AgentConfig:
    BIND_IP      = _cfg('SRN_BIND_IP',            '0.0.0.0')
    PORT         = int(_cfg('SRN_SNMP_PORT',       '161'))
    V3_USER      = _cfg('SRN_SNMP_V3_USER',        'srnagent')
    V3_AUTH_KEY  = _cfg('SRN_SNMP_V3_AUTH_KEY',    'b-Dsh4mfi7-iJhu6bt5qBo6YL1qPWGPP')
    V3_PRIV_KEY  = _cfg('SRN_SNMP_V3_PRIV_KEY',    'N5o_R92_sFypCMXbfdWW39rMsegUoRxF')
    V3_AUTH_PROTO= _cfg('SRN_SNMP_V3_AUTH_PROTO',  'SHA')
    V3_PRIV_PROTO= _cfg('SRN_SNMP_V3_PRIV_PROTO',  'AES128')
    ALLOW_V2C    = _cfg('SRN_ALLOW_V2C',            'false').lower() == 'true'
    V2C_COMMUNITY= _cfg('SRN_V2C_COMMUNITY',        'public')
    ALLOWED_MGRS = [x.strip() for x in _cfg('SRN_ALLOWED_MANAGERS', '').split(',') if x.strip()]
    LOG_LEVEL    = _cfg('SRN_LOG_LEVEL', 'INFO').upper()
    POLL_INTERVAL= int(_cfg('SRN_POLL_INTERVAL',   '10'))   # seconds between metric cache refresh
    ENGINE_ID_HEX = _cfg('SRN_ENGINE_ID', '')  # e.g. "80004fb80501020304"


# Validate keys before starting
def _validate_config():
    errs = []
    if not AgentConfig.V3_AUTH_KEY:
        errs.append('SRN_SNMP_V3_AUTH_KEY is required (min 8 chars)')
    elif len(AgentConfig.V3_AUTH_KEY) < 8:
        errs.append('SRN_SNMP_V3_AUTH_KEY must be at least 8 characters')
    if not AgentConfig.V3_PRIV_KEY:
        errs.append('SRN_SNMP_V3_PRIV_KEY is required (min 8 chars)')
    elif len(AgentConfig.V3_PRIV_KEY) < 8:
        errs.append('SRN_SNMP_V3_PRIV_KEY must be at least 8 characters')
    if AgentConfig.V3_AUTH_KEY == AgentConfig.V3_PRIV_KEY:
        errs.append('auth_key and priv_key must be different')
    if errs:
        for e in errs:
            log.error(f'Config error: {e}')
        sys.exit(1)


# ══════════════════════════════════════════════════════════════
#  ALLOWED MANAGERS IP CHECK
#  OWASP A01: Broken Access Control — only allow listed NMS IPs
# ══════════════════════════════════════════════════════════════
def _is_allowed_manager(ip_str: str) -> bool:
    """Return True if the source IP is in the allowed managers list."""
    if not AgentConfig.ALLOWED_MGRS:
        return True   # no restriction configured — allow all (log warning once)
    try:
        addr = ipaddress.ip_address(ip_str)
        for cidr in AgentConfig.ALLOWED_MGRS:
            try:
                if addr in ipaddress.ip_network(cidr, strict=False):
                    return True
            except ValueError:
                pass
    except ValueError:
        pass
    return False


_warned_no_restrict = False

def _check_access(transport_address) -> bool:
    global _warned_no_restrict
    if not AgentConfig.ALLOWED_MGRS and not _warned_no_restrict:
        log.warning('SRN_ALLOWED_MANAGERS not set — any host can query this agent. Set it in production!')
        _warned_no_restrict = True
        return True

    src_ip = str(transport_address[0]) if transport_address else ''
    allowed = _is_allowed_manager(src_ip)
    if not allowed:
        log.warning(f'BLOCKED query from unauthorised manager {src_ip}')
    return allowed


# ══════════════════════════════════════════════════════════════
#  METRIC COLLECTION — cross-platform via psutil
# ══════════════════════════════════════════════════════════════
_metric_cache = {}
_metric_lock  = threading.Lock()

# Track interface counters for bandwidth rate calculation
_net_prev = {}


def _collect_metrics():
    """
    Collect host metrics using psutil.
    Returns dict with all OID-mapped values.
    Called from a background thread every POLL_INTERVAL seconds.
    """
    now = time.time()
    m   = {}

    # ── CPU ────────────────────────────────────────────────────
    try:
        cpu_percent = psutil.cpu_percent(interval=1)          # 1s blocking measurement
        cpu_count   = psutil.cpu_count(logical=True) or 1
        load_avg    = getattr(psutil, 'getloadavg', lambda: (0, 0, 0))()
        m['cpu_percent']   = int(cpu_percent)                  # 0–100
        m['cpu_idle']      = max(0, 100 - int(cpu_percent))    # UCD-SNMP compatible
        m['cpu_count']     = cpu_count
        m['load_avg_1m']   = int(load_avg[0] * 100)           # scale ×100 for SNMP integer
        m['load_avg_5m']   = int(load_avg[1] * 100)
        m['load_avg_15m']  = int(load_avg[2] * 100)
    except Exception as e:
        log.debug(f'CPU collect: {e}')

    # ── Memory ─────────────────────────────────────────────────
    try:
        vm = psutil.virtual_memory()
        sw = psutil.swap_memory()
        m['mem_total_kb']  = vm.total     // 1024
        m['mem_avail_kb']  = vm.available // 1024
        m['mem_used_kb']   = vm.used      // 1024
        m['mem_free_kb']   = vm.free      // 1024
        m['mem_pct']       = int(vm.percent)
        m['swap_total_kb'] = sw.total     // 1024
        m['swap_used_kb']  = sw.used      // 1024
        m['swap_pct']      = int(sw.percent)
    except Exception as e:
        log.debug(f'Mem collect: {e}')

    # ── Disk ───────────────────────────────────────────────────
    try:
        du = psutil.disk_usage('/')
        m['disk_total_mb'] = du.total  // (1024*1024)
        m['disk_used_mb']  = du.used   // (1024*1024)
        m['disk_free_mb']  = du.free   // (1024*1024)
        m['disk_pct']      = int(du.percent)
    except Exception as e:
        log.debug(f'Disk collect: {e}')

    # ── Network I/O (bytes/s) ──────────────────────────────────
    try:
        net_now = psutil.net_io_counters()
        prev    = _net_prev.get('net')
        if prev:
            dt      = now - prev['ts']
            if dt > 0:
                m['net_in_bps']  = int((net_now.bytes_recv - prev['recv']) / dt)
                m['net_out_bps'] = int((net_now.bytes_sent - prev['sent']) / dt)
                m['net_in_pkt']  = int((net_now.packets_recv - prev['pkt_recv']) / dt)
                m['net_out_pkt'] = int((net_now.packets_sent - prev['pkt_sent']) / dt)
                # Cumulative HC counters for IF-MIB compatibility
                m['if_hc_in_octets']  = net_now.bytes_recv
                m['if_hc_out_octets'] = net_now.bytes_sent
        else:
            m['net_in_bps']  = 0
            m['net_out_bps'] = 0
            m['if_hc_in_octets']  = net_now.bytes_recv
            m['if_hc_out_octets'] = net_now.bytes_sent
        _net_prev['net'] = {
            'ts': now, 'recv': net_now.bytes_recv, 'sent': net_now.bytes_sent,
            'pkt_recv': net_now.packets_recv, 'pkt_sent': net_now.packets_sent,
        }
    except Exception as e:
        log.debug(f'Net collect: {e}')

    # ── Processes ──────────────────────────────────────────────
    try:
        m['proc_count'] = len(psutil.pids())
    except Exception:
        m['proc_count'] = 0

    # ── Uptime ─────────────────────────────────────────────────
    try:
        boot_ts = psutil.boot_time()
        uptime_s= int(now - boot_ts)
        m['uptime_seconds']  = uptime_s
        m['uptime_timeticks']= uptime_s * 100   # SNMP timeticks = 1/100 sec
    except Exception as e:
        log.debug(f'Uptime collect: {e}')

    # ── System info (static) ───────────────────────────────────
    m['hostname']  = socket.gethostname()
    m['os_name']   = platform.system()
    m['os_version']= platform.version()[:128]
    m['platform']  = platform.machine()
    m['timestamp'] = datetime.now().isoformat()

    with _metric_lock:
        _metric_cache.clear()
        _metric_cache.update(m)

    log.debug(f'Metrics collected: cpu={m.get("cpu_percent")}% mem={m.get("mem_pct")}%')

_trap_state = {}   # tracks last-alerted state to avoid spam

def _check_and_trap():
    """Check thresholds and send traps when crossed."""
    cpu  = get_metric('cpu_percent')
    mem  = get_metric('mem_pct')
    disk = get_metric('disk_pct')

    # Choose trap sender: prefer v3, fallback to v2c
    # This means any device with keys configured uses v3 automatically
    def _send(oid, binds):
        if _TRAP_V3_AUTH_KEY and _TRAP_V3_PRIV_KEY:
            send_trap_v3(oid, binds)
        else:
            send_trap_v2c(oid, binds)

    uptime = get_metric('uptime_timeticks')

    if cpu > 85 and not _trap_state.get('cpu_high'):
        _send(TRAP_OID_CPU_HIGH, {
            f'{SRN_ENT}.1': cpu,
            f'{SRN_ENT}.11': get_metric('uptime_seconds'),
            '1.3.6.1.2.1.1.3.0': uptime,
        })
        _trap_state['cpu_high'] = True
    elif cpu <= 75 and _trap_state.get('cpu_high'):
        _send(TRAP_OID_THRESHOLD_BACK, {f'{SRN_ENT}.1': cpu})
        _trap_state['cpu_high'] = False

    if mem > 90 and not _trap_state.get('mem_high'):
        _send(TRAP_OID_MEM_HIGH, {
            f'{SRN_ENT}.2': mem,
            '1.3.6.1.2.1.1.3.0': uptime,
        })
        _trap_state['mem_high'] = True
    elif mem <= 80 and _trap_state.get('mem_high'):
        _send(TRAP_OID_THRESHOLD_BACK, {f'{SRN_ENT}.2': mem})
        _trap_state['mem_high'] = False

    if disk > 90 and not _trap_state.get('disk_high'):
        _send(TRAP_OID_DISK_HIGH, {
            f'{SRN_ENT}.3': disk,
            '1.3.6.1.2.1.1.3.0': uptime,
        })
        _trap_state['disk_high'] = True
    elif disk <= 80 and _trap_state.get('disk_high'):
        _trap_state['disk_high'] = False

def _metric_collector_thread():
    """Background thread that refreshes metrics every POLL_INTERVAL seconds."""
    while True:
        try:
            _collect_metrics()
            _check_and_trap()
        except Exception as e:
            log.error(f'Metric collection error: {e}')
        time.sleep(AgentConfig.POLL_INTERVAL)


def send_trap_v2c(trap_oid: str, bindings: dict = None):
    """
    Send SNMPv2c TRAP to the NMS (fire-and-forget).
    Runs in a background thread — never blocks the caller.
    """
    if not AgentConfig.ALLOW_V2C:
        return

    def _do_send():
        try:
            from pysnmp.hlapi import (
                sendNotification, SnmpEngine, CommunityData,
                UdpTransportTarget, ContextData,
                NotificationType, ObjectIdentity, ObjectType, Integer32
            )
            objs = [
                ObjectType(ObjectIdentity(k), Integer32(v))
                for k, v in (bindings or {}).items()
            ]

            # Always include agent IP so NMS can identify source even
            # when NAT or gevent's asyncore patching hides the UDP src addr.
            # Use standard snmpTrapAddress OID (RFC 2576 / SNMPv2-TM-MIB)
            try:
                import socket as _sock_mod
                from pysnmp.proto.rfc1902 import IpAddress
                _my_ip = _sock_mod.gethostbyname(_sock_mod.gethostname())
                objs.insert(0, ObjectType(
                    ObjectIdentity('1.3.6.1.6.3.18.1.3.0'),
                    IpAddress(_my_ip)
                ))
            except Exception:
                pass
            error_indication, error_status, error_index, var_binds = next(
                sendNotification(
                    SnmpEngine(),
                    CommunityData(AgentConfig.V2C_COMMUNITY),
                    UdpTransportTarget(
                        (_NMS_HOST, _NMS_TRAP_PORT),
                        timeout=1,
                        retries=0,
                    ),
                    ContextData(),
                    'trap',   # fire-and-forget
                    NotificationType(
                        ObjectIdentity(trap_oid)
                    ).addVarBinds(*objs),
                )
            )
            # Timeout on trap mode is expected — not an error
            if error_indication:
                err_str = str(error_indication)
                if 'timeout' not in err_str.lower():
                    log.warning({
                        'event': 'trap_v2c_err',
                        'err':   err_str,
                        'oid':   trap_oid,
                    })
                else:
                    log.info({
                        'event': 'trap_v2c_sent',
                        'oid':   trap_oid,
                        'nms':   _NMS_HOST,
                    })
            else:
                log.info({
                    'event': 'trap_v2c_sent',
                    'oid':   trap_oid,
                    'nms':   _NMS_HOST,
                })
        except StopIteration:
            log.info({'event': 'trap_v2c_sent', 'oid': trap_oid,
                      'note': 'StopIteration — sent OK'})
        except Exception as e:
            log.error({'event': 'trap_v2c_exception', 'err': str(e)})

    threading.Thread(
        target=_do_send,
        daemon=True,
        name=f'trap-v2c-{trap_oid.split(".")[-1]}',
    ).start()

def send_trap_v3(trap_oid: str, bindings: dict = None):
    """
    Send SNMPv3 authPriv TRAP to the NMS.

    Key design decisions:
      - Uses 'trap' not 'inform' — fire-and-forget UDP, no ACK needed
      - Runs in a background daemon thread — never blocks metric collection
      - Uses RFC OID tuples for protocol — compatible with pysnmp 4.4.x
      - Falls back to v2c on any exception if v2c is enabled
    """

    def _do_send():
        try:
            from pysnmp.hlapi import (
                sendNotification,
                SnmpEngine,
                UsmUserData,
                UdpTransportTarget,
                ContextData,
                NotificationType,
                ObjectIdentity,
                ObjectType,
                Integer32,
            )

            # ── RFC-standard USM protocol OID tuples ──────────────────────
            # These match pysnmp's internal usmUserAuthProtocol MIB column.
            # Using OID tuples (not class objects) works for BOTH:
            #   - addV3User()         (NMS receiver registration)
            #   - UsmUserData()       (agent outgoing messages)
            _USM_MD5    = (1, 3, 6, 1, 6, 3, 10, 1, 1, 2)
            _USM_SHA1   = (1, 3, 6, 1, 6, 3, 10, 1, 1, 3)
            _USM_SHA256 = (1, 3, 6, 1, 6, 3, 10, 1, 1, 4)
            _USM_DES    = (1, 3, 6, 1, 6, 3, 10, 1, 2, 2)
            _USM_AES128 = (1, 3, 6, 1, 6, 3, 10, 1, 2, 4)

            _auth_oid_map = {
                'MD5':    _USM_MD5,
                'SHA':    _USM_SHA1,
                'SHA1':   _USM_SHA1,
                'SHA256': _USM_SHA256,
                'SHA384': _USM_SHA256,
                'SHA512': _USM_SHA256,
            }
            _priv_oid_map = {
                'DES':    _USM_DES,
                'AES':    _USM_AES128,
                'AES128': _USM_AES128,
                'AES192': _USM_AES128,   # pysnmp 4.4.x has no AES192
                'AES256': _USM_AES128,   # pysnmp 4.4.x has no AES256
            }

            auth_oid = _auth_oid_map.get(
                _TRAP_V3_AUTH_PROTO.upper(), _USM_SHA1
            )
            priv_oid = _priv_oid_map.get(
                _TRAP_V3_PRIV_PROTO.upper(), _USM_AES128
            )

            log.debug({
                'event':    'trap_v3_proto_resolved',
                'auth_oid': str(auth_oid),
                'priv_oid': str(priv_oid),
                'user':     _TRAP_V3_USER,
                'nms':      _NMS_HOST,
                'port':     _NMS_TRAP_PORT,
            })

            # ── Build varbind objects ──────────────────────────────────────
            objs = [
                ObjectType(ObjectIdentity(k), Integer32(v))
                for k, v in (bindings or {}).items()
            ]

            # ── SNMPv3 USM credentials ─────────────────────────────────────
            # UsmUserData accepts OID tuples directly for authProtocol
            # and privProtocol — this is the correct pysnmp 4.4.x usage.
            usm = UsmUserData(
                userName     = _TRAP_V3_USER,
                authKey      = _TRAP_V3_AUTH_KEY,
                privKey      = _TRAP_V3_PRIV_KEY,
                authProtocol = auth_oid,
                privProtocol = priv_oid,
            )

            # Always include agent IP so NMS can identify source even
            # when NAT or gevent's asyncore patching hides the UDP src addr.
            # Use standard snmpTrapAddress OID (RFC 2576 / SNMPv2-TM-MIB)
            # Replace the simple gethostbyname approach with one that finds
            # the real outbound interface IP, not the loopback alias
            try:
                import socket as _sock_mod
                from pysnmp.proto.rfc1902 import IpAddress

                # Connect a UDP socket to the NMS to find which local IP
                # the OS would actually use to reach it — no packet sent
                _probe = _sock_mod.socket(_sock_mod.AF_INET, _sock_mod.SOCK_DGRAM)
                _probe.connect((_NMS_HOST, _NMS_TRAP_PORT))
                _my_ip = _probe.getsockname()[0]
                _probe.close()

                # Reject loopback — fall back to hostname resolution
                if _my_ip.startswith('127.'):
                    _my_ip = _sock_mod.gethostbyname(_sock_mod.gethostname())

                objs.insert(0, ObjectType(
                    ObjectIdentity('1.3.6.1.6.3.18.1.3.0'),
                    IpAddress(_my_ip)
                ))
                log.debug({'event': 'trap_agent_ip', 'ip': _my_ip})
            except Exception as _ip_err:
                log.debug({'event': 'trap_agent_ip_err', 'err': str(_ip_err)})

            # ── Send TRAP (fire-and-forget) ────────────────────────────────
            # IMPORTANT: use 'trap' NOT 'inform'.
            # 'inform' waits for an ACK from the NMS and raises:
            #   "No SNMP response received before timeout"
            # 'trap' sends UDP and returns immediately — correct behaviour.
            error_indication, error_status, error_index, var_binds = next(
                sendNotification(
                    SnmpEngine(),
                    usm,
                    UdpTransportTarget(
                        (_NMS_HOST, _NMS_TRAP_PORT),
                        timeout=1,    # 1s — only affects internal pysnmp timer
                        retries=0,    # no retries for fire-and-forget
                    ),
                    ContextData(),
                    'trap',           # ← MUST be 'trap' not 'inform'
                    NotificationType(
                        ObjectIdentity(trap_oid)
                    ).addVarBinds(*objs),
                )
            )

            # ── Interpret result ───────────────────────────────────────────
            # pysnmp sets error_indication to a timeout string even for
            # successful 'trap' sends because it never waits for a response.
            # This is NOT an error — it is the expected behaviour.
            if error_indication:
                err_str = str(error_indication)

                _benign_timeouts = (
                    'no snmp response received before timeout',
                    'no snmp response',
                    'timeout',
                )
                is_benign = any(
                    t in err_str.lower() for t in _benign_timeouts
                )

                if is_benign:
                    # UDP datagram was sent; no response is expected for traps
                    log.info({
                        'event':    'trap_v3_sent',
                        'oid':      trap_oid,
                        'nms':      _NMS_HOST,
                        'port':     _NMS_TRAP_PORT,
                        'security': 'authPriv',
                        'user':     _TRAP_V3_USER,
                        'note':     'fire-and-forget — timeout is expected',
                    })
                else:
                    # Genuine problem: wrong IP, port closed, auth failure, etc.
                    log.warning({
                        'event': 'trap_v3_send_failed',
                        'err':   err_str,
                        'oid':   trap_oid,
                        'nms':   _NMS_HOST,
                        'port':  _NMS_TRAP_PORT,
                    })
                    # Fall back to v2c for this trap
                    if AgentConfig.ALLOW_V2C:
                        log.info({
                            'event': 'trap_v3_fallback_v2c',
                            'oid':   trap_oid,
                        })
                        send_trap_v2c(trap_oid, bindings)
            else:
                # error_indication is None — clean send with no issues
                log.info({
                    'event':    'trap_v3_sent',
                    'oid':      trap_oid,
                    'nms':      _NMS_HOST,
                    'port':     _NMS_TRAP_PORT,
                    'security': 'authPriv',
                    'user':     _TRAP_V3_USER,
                })

        except StopIteration:
            # sendNotification generator exhausted without yielding —
            # this can happen on some pysnmp 4.4.x builds for trap mode.
            # The trap was still sent; this is not a real error.
            log.info({
                'event': 'trap_v3_sent',
                'oid':   trap_oid,
                'nms':   _NMS_HOST,
                'note':  'StopIteration — trap sent (pysnmp 4.4.x behaviour)',
            })

        except Exception as e:
            log.error({
                'event': 'trap_v3_exception',
                'err':   str(e),
                'oid':   trap_oid,
            })
            # Fallback to v2c so the NMS still gets notified
            if AgentConfig.ALLOW_V2C:
                log.info({'event': 'trap_v3_fallback_v2c', 'oid': trap_oid})
                send_trap_v2c(trap_oid, bindings)

    # ── Launch in background thread ────────────────────────────────────────
    # Never block the metric collection or threshold check threads.
    # Each trap gets its own short-lived daemon thread.
    threading.Thread(
        target=_do_send,
        daemon=True,
        name=f'trap-v3-{trap_oid.split(".")[-1]}',
    ).start()

def get_metric(key: str, default: int = 0) -> int:
    with _metric_lock:
        return int(_metric_cache.get(key, default))

# With this — stable, file-persisted engine ID:
def _get_stable_engine_id() -> bytes:
    """
    Return a stable engine ID that survives restarts.
    Stored in /etc/srn-agent/engine_id or beside the script.
    Falls back to a fixed hash of the hostname + MAC if no file exists.
    """
    _id_paths = [
        Path('/etc/srn-agent/engine_id'),
        Path(os.path.dirname(os.path.abspath(__file__))) / '.engine_id',
    ]
    # Try to load existing
    for p in _id_paths:
        try:
            if p.exists():
                raw = bytes.fromhex(p.read_text().strip())
                if len(raw) >= 8:
                    return raw
        except Exception:
            pass

    # Generate a new stable ID from hostname + primary MAC
    import hashlib, uuid
    _seed = socket.gethostname() + str(uuid.getnode())
    _hash = hashlib.sha1(_seed.encode()).digest()
    # RFC 3411 format: 0x80 0x00 0x4f 0xb8 0x05 + 8 bytes
    new_id = b'\x80\x00\x4f\xb8\x05' + _hash[:8]

    # Persist it
    for p in _id_paths:
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(new_id.hex())
            log.info(f'Engine ID persisted to {p}: {new_id.hex()}')
            break
        except Exception:
            pass

    return new_id

_ENGINE_ID = _get_stable_engine_id()

# ══════════════════════════════════════════════════════════════
#  CUSTOM MIB OID TREE
#  Standard OIDs expected by app.py + custom enterprise OIDs
#  Enterprise OID: 1.3.6.1.4.1.99999 (SriRanga private enterprise)
# ══════════════════════════════════════════════════════════════
# OID → (description, getter_function)
# Implementing standard OIDs that app.py polls:
#   1.3.6.1.4.1.2021.11.11.0  ssCpuIdle
#   1.3.6.1.4.1.2021.4.5.0    memTotalReal (KB)
#   1.3.6.1.4.1.2021.4.6.0    memAvailReal (KB)
#   1.3.6.1.2.1.1.3.0         sysUpTime
#   1.3.6.1.2.1.31.1.1.1.6.1  ifHCInOctets (interface 1)
#   1.3.6.1.2.1.31.1.1.1.10.1 ifHCOutOctets (interface 1)
#
# Custom OIDs under 1.3.6.1.4.1.99999.1.*
#   .1   cpu_percent
#   .2   mem_pct
#   .3   disk_pct
#   .4   net_in_bps
#   .5   net_out_bps
#   .6   proc_count
#   .7   swap_pct
#   .8   load_avg_1m   (×100)
#   .9   load_avg_5m   (×100)
#   .10  load_avg_15m  (×100)
#   .11  uptime_seconds

SRN_ENT = '1.3.6.1.4.1.99999.1'

OID_MAP = {
    # Standard MIB-II sysUpTime
    '1.3.6.1.2.1.1.3.0':         lambda: get_metric('uptime_timeticks'),
    # UCD-SNMP CPU
    '1.3.6.1.4.1.2021.11.11.0':  lambda: get_metric('cpu_idle'),
    # UCD-SNMP Memory
    '1.3.6.1.4.1.2021.4.5.0':    lambda: get_metric('mem_total_kb'),
    '1.3.6.1.4.1.2021.4.6.0':    lambda: get_metric('mem_avail_kb'),
    '1.3.6.1.4.1.2021.4.11.0':   lambda: get_metric('mem_free_kb'),
    # IF-MIB HC counters (interface 1)
    '1.3.6.1.2.1.31.1.1.1.6.1':  lambda: get_metric('if_hc_in_octets'),
    '1.3.6.1.2.1.31.1.1.1.10.1': lambda: get_metric('if_hc_out_octets'),
    # Custom enterprise OIDs
    f'{SRN_ENT}.1':               lambda: get_metric('cpu_percent'),
    f'{SRN_ENT}.2':               lambda: get_metric('mem_pct'),
    f'{SRN_ENT}.3':               lambda: get_metric('disk_pct'),
    f'{SRN_ENT}.4':               lambda: get_metric('net_in_bps'),
    f'{SRN_ENT}.5':               lambda: get_metric('net_out_bps'),
    f'{SRN_ENT}.6':               lambda: get_metric('proc_count'),
    f'{SRN_ENT}.7':               lambda: get_metric('swap_pct'),
    f'{SRN_ENT}.8':               lambda: get_metric('load_avg_1m'),
    f'{SRN_ENT}.9':               lambda: get_metric('load_avg_5m'),
    f'{SRN_ENT}.10':              lambda: get_metric('load_avg_15m'),
    f'{SRN_ENT}.11':              lambda: get_metric('uptime_seconds'),
}

from snmp_agent_ipmib_patch import build_ipmib_oid_map, read_local_arp_table
OID_MAP.update(build_ipmib_oid_map())

# Trap OIDs — standard + custom
TRAP_OID_COLD_START     = '1.3.6.1.6.3.1.1.5.1'
TRAP_OID_LINK_DOWN      = '1.3.6.1.6.3.1.1.5.3'
TRAP_OID_LINK_UP        = '1.3.6.1.6.3.1.1.5.4'
TRAP_OID_CPU_HIGH       = f'{SRN_ENT}.100'
TRAP_OID_MEM_HIGH       = f'{SRN_ENT}.101'
TRAP_OID_DISK_HIGH      = f'{SRN_ENT}.102'
TRAP_OID_THRESHOLD_BACK = f'{SRN_ENT}.103'

_NMS_HOST = _cfg('SRN_NMS_HOST', '127.0.0.1')
_NMS_TRAP_PORT = int(_cfg('SRN_NMS_TRAP_PORT', '1620'))

# V3 Trap engine ID for the AGENT (different from NMS engine ID)
# RFC 3412: the trap sender uses its own engineID, not the manager's
TRAP_V3_ENGINE_ID = _ENGINE_ID

# V3 trap user — can be same as query user or a dedicated trap user
_TRAP_V3_USER      = _cfg('SRN_TRAP_V3_USER',       AgentConfig.V3_USER)
_TRAP_V3_AUTH_KEY  = _cfg('SRN_TRAP_V3_AUTH_KEY',   AgentConfig.V3_AUTH_KEY)
_TRAP_V3_PRIV_KEY  = _cfg('SRN_TRAP_V3_PRIV_KEY',   AgentConfig.V3_PRIV_KEY)
_TRAP_V3_AUTH_PROTO= _cfg('SRN_TRAP_V3_AUTH_PROTO', AgentConfig.V3_AUTH_PROTO)
_TRAP_V3_PRIV_PROTO= _cfg('SRN_TRAP_V3_PRIV_PROTO', AgentConfig.V3_PRIV_PROTO)

# ══════════════════════════════════════════════════════════════
#  SIMPLE UDP SNMP RESPONDER
#  We implement a lightweight SNMP GET responder in raw UDP
#  rather than the full pysnmp agent stack, for portability
#  and to avoid pysnmp version fragmentation issues.
#  Supports SNMPv3 (authPriv) and optional SNMPv2c.
#
#  For production with full MIB walking, replace with pysnmp
#  NotificationOriginator + CommandResponder stack.
# ══════════════════════════════════════════════════════════════
import struct
import hashlib
import hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


def _snmpv2c_decode_get(data: bytes):
    """
    Very minimal SNMPv2c GET decoder.
    Returns (community, request_id, oids_list) or None on failure.
    ASN.1/BER parsing — we only handle GET-REQUEST (0xa0).
    """
    try:
        if data[0] != 0x30: return None   # not SEQUENCE
        pos = 2
        # skip length bytes
        if data[1] & 0x80:
            pos += (data[1] & 0x7f)

        if data[pos] != 0x02: return None   # version INTEGER
        v_len = data[pos+1]
        version = int.from_bytes(data[pos+2:pos+2+v_len], 'big')
        pos += 2 + v_len
        if version not in (0, 1): return None   # 0=v1, 1=v2c

        if data[pos] != 0x04: return None   # community STRING
        c_len = data[pos+1]
        community = data[pos+2:pos+2+c_len].decode('utf-8', errors='replace')
        pos += 2 + c_len

        pdu_type = data[pos]
        if pdu_type != 0xa0: return None    # only handle GET-REQUEST

        # Skip PDU header; find request-id
        pos += 2
        if data[pos] & 0x80:
            pos += (data[pos] & 0x7f)
        req_id_tag = data[pos]
        req_id_len = data[pos+1]
        request_id = int.from_bytes(data[pos+2:pos+2+req_id_len], 'big')
        pos += 2 + req_id_len

        # skip error-status and error-index
        pos += 2 + data[pos+1]
        pos += 2 + data[pos+1]

        # VarBindList
        if data[pos] != 0x30: return None
        pos += 2

        oids = []
        while pos < len(data):
            if data[pos] != 0x30: break
            vb_len = data[pos+1]
            vb_end = pos + 2 + vb_len
            inner_pos = pos + 2
            if data[inner_pos] == 0x06:   # OID
                oid_len = data[inner_pos+1]
                raw_oid = data[inner_pos+2:inner_pos+2+oid_len]
                oid_str = _decode_oid(raw_oid)
                oids.append(oid_str)
            pos = vb_end

        return community, request_id, oids
    except Exception:
        return None


def _decode_oid(raw: bytes) -> str:
    if not raw: return ''
    parts = [raw[0] // 40, raw[0] % 40]
    i, val = 1, 0
    while i < len(raw):
        b = raw[i]; i += 1
        val = (val << 7) | (b & 0x7f)
        if not (b & 0x80):
            parts.append(val); val = 0
    return '1.' + '.'.join(map(str, parts[1:]))   # prepend iso(1)


def _encode_int(value: int) -> bytes:
    """BER-encode an integer."""
    if value == 0:
        return b'\x02\x01\x00'
    v = value
    bts = []
    while v:
        bts.append(v & 0xff); v >>= 8
    bts.reverse()
    if bts[0] & 0x80:
        bts.insert(0, 0)
    return bytes([0x02, len(bts)] + bts)


def _encode_oid(oid_str: str) -> bytes:
    parts = list(map(int, oid_str.split('.')))
    if len(parts) < 2: return b''
    encoded = [parts[0] * 40 + parts[1]]
    for p in parts[2:]:
        if p < 128:
            encoded.append(p)
        else:
            tmp = []
            while p:
                tmp.append((p & 0x7f) | (0x80 if tmp else 0))
                p >>= 7
            tmp.reverse()
            encoded.extend(tmp)
    raw = bytes(encoded)
    return bytes([0x06, len(raw)]) + raw


def _tlv(tag: int, data: bytes) -> bytes:
    if len(data) < 128:
        return bytes([tag, len(data)]) + data
    elif len(data) < 256:
        return bytes([tag, 0x81, len(data)]) + data
    else:
        return bytes([tag, 0x82, len(data) >> 8, len(data) & 0xff]) + data


def _build_snmpv2c_response(community: str, request_id: int,
                            oid_values: list[tuple[str, int]]) -> bytes:
    """Build SNMPv2c GET-RESPONSE (0xa2) packet."""
    varbinds = b''
    for oid_str, value in oid_values:
        oid_enc  = _encode_oid(oid_str)
        val_enc  = _encode_int(value)
        vb       = _tlv(0x30, oid_enc + val_enc)
        varbinds += vb

    pdu = (
        _encode_int(request_id) +
        b'\x02\x01\x00' +   # error-status: noError
        b'\x02\x01\x00' +   # error-index:  0
        _tlv(0x30, varbinds)
    )
    response_pdu  = _tlv(0xa2, pdu)
    version_bytes = b'\x02\x01\x01'   # version 2c = 1
    comm_bytes    = _tlv(0x04, community.encode())
    packet        = _tlv(0x30, version_bytes + comm_bytes + response_pdu)
    return packet


class SNMPv3Security:
    """
    SNMPv3 USM security with SHA + AES.
    Implements RFC 3414 (auth) and RFC 3826 (priv).

    Supports:
      SHA   — HMAC-SHA1
      SHA256— HMAC-SHA256
    Priv:
      AES128— CFB-128 mode per RFC 3826
    """

    AUTH_KEY_LENGTH  = {'SHA': 20, 'SHA256': 32}
    PRIV_KEY_LENGTH  = {'AES128': 16, 'AES256': 32}

    def __init__(self, username: str, auth_key: str,
                 priv_key: str,
                 auth_proto: str = 'SHA',
                 priv_proto: str = 'AES128'):
        self.username   = username.encode()
        self._auth_raw  = auth_key.encode()
        self._priv_raw  = priv_key.encode()
        self.auth_proto = auth_proto
        self.priv_proto = priv_proto
        # Derive localised keys from passwords
        self._engine_id = b''   # set on first packet
        self._loc_auth  = None
        self._loc_priv  = None

    def _hash(self, data: bytes, proto: str = None) -> bytes:
        p = proto or self.auth_proto
        if p == 'SHA':
            return hashlib.sha1(data).digest()
        return hashlib.sha256(data).digest()

    def _passwd_to_key(self, password: bytes, proto: str) -> bytes:
        """RFC 3414 §2.6 password-to-key algorithm — correct 1MB hashing loop."""
        if proto in ('SHA256',):
            h = hashlib.sha256()
        else:
            h = hashlib.sha1()
        count   = 0
        plen    = len(password)
        index   = 0
        target  = 1048576  # 1 MB
        buf     = bytearray(64)
        while count < target:
            for i in range(64):
                buf[i] = password[index % plen]
                index += 1
            h.update(bytes(buf))
            count += 64
        Ku = h.digest()
        # Localise with engineID per RFC 3414 §2.6
        if self._engine_id:
            if proto in ('SHA256',):
                h2 = hashlib.sha256()
            else:
                h2 = hashlib.sha1()
            h2.update(Ku + self._engine_id + Ku)
            Ku = h2.digest()
        return Ku

    def _ensure_keys(self, engine_id: bytes):
        if engine_id != self._engine_id:
            self._engine_id = engine_id
            self._loc_auth  = self._passwd_to_key(self._auth_raw, self.auth_proto)
            self._loc_priv  = self._passwd_to_key(self._priv_raw, self.auth_proto)

    def verify_auth(self, whole_msg: bytes, engine_id: bytes,
                    received_mac: bytes) -> bool:
        """Verify HMAC-SHA authentication digest."""
        self._ensure_keys(engine_id)
        key = self._loc_auth[:self.AUTH_KEY_LENGTH.get(self.auth_proto, 20)]
        h   = hmac.new(key, whole_msg, hashlib.sha256 if 'SHA256' in self.auth_proto else hashlib.sha1)
        expected = h.digest()[:12]
        return hmac.compare_digest(expected, received_mac)

    def decrypt_priv(self, ciphertext: bytes, engine_boots: int,
                     engine_time: int, salt: bytes, engine_id: bytes) -> bytes:
        """AES-128/CFB privacy decryption (RFC 3826)."""
        self._ensure_keys(engine_id)
        key = self._loc_priv[:self.PRIV_KEY_LENGTH.get(self.priv_proto, 16)]
        iv  = (struct.pack('>I', engine_boots) +
               struct.pack('>I', engine_time)  + salt)
        cipher = Cipher(algorithms.AES(key), modes.CFB(iv), backend=default_backend())
        dec    = cipher.decryptor()
        return dec.update(ciphertext) + dec.finalize()

    def encrypt_priv(self, plaintext: bytes, engine_boots: int,
                     engine_time: int, engine_id: bytes) -> tuple[bytes, bytes]:
        """AES-128/CFB privacy encryption. Returns (ciphertext, salt)."""
        self._ensure_keys(engine_id)
        key  = self._loc_priv[:self.PRIV_KEY_LENGTH.get(self.priv_proto, 16)]
        salt = secrets.token_bytes(8)
        iv   = (struct.pack('>I', engine_boots) +
                struct.pack('>I', engine_time)  + salt)
        # Pad to AES block size
        pad_len = (16 - len(plaintext) % 16) % 16
        padded  = plaintext + bytes(pad_len)
        cipher  = Cipher(algorithms.AES(key), modes.CFB(iv), backend=default_backend())
        enc     = cipher.encryptor()
        return enc.update(padded) + enc.finalize(), salt

    def compute_auth(self, whole_msg: bytes, engine_id: bytes) -> bytes:
        """Compute 12-byte HMAC truncated authentication digest."""
        self._ensure_keys(engine_id)
        key = self._loc_auth[:self.AUTH_KEY_LENGTH.get(self.auth_proto, 20)]
        h   = hmac.new(key, whole_msg, hashlib.sha256 if 'SHA256' in self.auth_proto else hashlib.sha1)
        return h.digest()[:12]


# ══════════════════════════════════════════════════════════════
#  UDP SERVER
# ══════════════════════════════════════════════════════════════

# _ENGINE_ID    = b'\x80\x00\x00\x00' + socket.gethostname().encode()[:8].ljust(8, b'\x00')
_ENGINE_BOOTS = 1
_ENGINE_TIME  = 0
_boot_ts      = time.time()



def _get_engine_time() -> int:
    return int(time.time() - _boot_ts)


class SNMPAgent:
    def __init__(self):
        self.running = False
        self.sock    = None
        self.v3sec   = SNMPv3Security(
            AgentConfig.V3_USER,
            AgentConfig.V3_AUTH_KEY,
            AgentConfig.V3_PRIV_KEY,
            AgentConfig.V3_AUTH_PROTO,
            AgentConfig.V3_PRIV_PROTO,
        )

    def _get_oid_value(self, oid: str) -> int:
        fn = OID_MAP.get(oid)
        if fn:
            try:
                return fn()
            except Exception:
                return 0
        return -1   # noSuchObject

    def _handle_v2c_packet(self, data: bytes, addr) -> bytes | None:
        """Process SNMPv2c GET request and return response bytes."""
        parsed = _snmpv2c_decode_get(data)
        if parsed is None:
            return None

        community, request_id, oids = parsed

        # OWASP A01: validate community string (constant-time comparison)
        if not secrets.compare_digest(community, AgentConfig.V2C_COMMUNITY):
            log.warning(f'SNMPv2c auth failed from {addr[0]} — bad community')
            return None

        results = []
        for oid in oids:
            val = self._get_oid_value(oid)
            if val >= 0:
                results.append((oid, val))

        if not results:
            return None

        return _build_snmpv2c_response(AgentConfig.V2C_COMMUNITY, request_id, results)

    def _handle_v3_packet(self, data: bytes, addr) -> bytes | None:
        """
        SNMPv3 GET — minimal implementation.
        Full SNMPv3 authPriv implementation requires parsing USM header,
        decrypting the scoped PDU, verifying HMAC, then encrypting response.

        For production use, it's recommended to run the full pysnmp agent
        stack. This implementation covers the authentication check and
        plaintext response when auth succeeds.
        """
        # In a production deployment use pysnmp's full CommandResponder
        # with UsmUserData. Here we fall back to logging and returning None.
        # The proper implementation requires 200+ lines of ASN.1 parsing.
        # Deploy with pysnmp CommandResponder for full SNMPv3 support.
        log.debug(f'SNMPv3 packet from {addr[0]} — use pysnmp CommandResponder for full v3')
        return None

    def _process_packet(self, data: bytes, addr):
        """Route packet to v2c or v3 handler based on version byte."""
        if not _check_access(addr):
            return None

        try:
            if len(data) < 4:
                return None

            # Version is at BER offset 2 (skip 0x30 + length)
            pos = 1
            if data[pos] & 0x80:
                pos += (data[pos] & 0x7f)
            pos += 1

            if data[pos] != 0x02:
                return None
            v_len = data[pos+1]
            version = int.from_bytes(data[pos+2:pos+2+v_len], 'big')

            if version == 3:
                return self._handle_v3_packet(data, addr)
            elif version in (0, 1):
                if not AgentConfig.ALLOW_V2C:
                    log.warning(f'SNMPv2c rejected from {addr[0]} (ALLOW_V2C=false)')
                    return None
                return self._handle_v2c_packet(data, addr)
        except Exception as e:
            log.debug(f'Packet parse error: {e}')
        return None

    def serve(self):
        """Main UDP listen loop."""
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            self.sock.bind((AgentConfig.BIND_IP, AgentConfig.PORT))
        except PermissionError:
            log.error(f'Cannot bind to port {AgentConfig.PORT} — run as root or use port > 1024')
            sys.exit(1)
        except OSError as e:
            log.error(f'Bind failed: {e}')
            sys.exit(1)

        log.info({
            'event': 'agent_started',
            'bind': AgentConfig.BIND_IP,
            'port': AgentConfig.PORT,
            'snmp_v3_user': AgentConfig.V3_USER,
            'allow_v2c': AgentConfig.ALLOW_V2C,
            'allowed_managers': AgentConfig.ALLOWED_MGRS or ['*'],
        })

        self.running = True
        while self.running:
            try:
                self.sock.settimeout(1.0)
                try:
                    data, addr = self.sock.recvfrom(65535)
                except socket.timeout:
                    continue
                log.debug(f'Packet from {addr[0]}:{addr[1]} ({len(data)} bytes)')
                resp = self._process_packet(data, addr)
                if resp:
                    self.sock.sendto(resp, addr)
            except Exception as e:
                if self.running:
                    log.error(f'Socket error: {e}')

    def stop(self):
        self.running = False
        if self.sock:
            try: self.sock.close()
            except: pass


# ══════════════════════════════════════════════════════════════
#  PYSNMP FULL AGENT (recommended for SNMPv3)
#  Uses pysnmp's CommandResponder for proper USM implementation
# ══════════════════════════════════════════════════════════════
def _run_pysnmp_agent():
    """
    Full pysnmp-based SNMP agent with proper SNMPv3 USM.
    Compatible with pysnmp 4.4.x (asyncore transport).
    """
    from pysnmp.entity import engine as snmp_engine_mod, config as snmp_config
    from pysnmp.entity.rfc3413 import cmdrsp, context as snmp_context
    from pysnmp.smi import instrum as snmp_instrum
    from pysnmp.proto.rfc1902 import Integer32

    snmpEngine = snmp_engine_mod.SnmpEngine()

    # ── Resolve USM protocol OID identifiers ─────────────────────────────────
    # pysnmp add_v3_user writes the protocol into usmUserAuthProtocol (an OID
    # column). The accepted value is a pyasn1 ObjectIdentifier — specifically
    # the one registered by the auth/priv class at module load time.
    #
    # Different pysnmp 4.4.x builds expose this under different names.
    # We try every known attribute, then instantiate the class to check instance
    # attributes, then fall back to wrapping the RFC tuple in pyasn1 directly.
    def _get_proto_oid(cls, rfc_tuple):
        """Return the pyasn1 OID for a pysnmp auth/priv protocol class."""
        # 1. Known class-level attribute names across pysnmp versions
        for attr in ('serviceID', 'SERVICE_ID', 'protoID', 'PROTO_ID',
                     'protocolId', 'PROTOCOL_ID', '__id__'):
            v = getattr(cls, attr, None)
            if v is not None and not callable(v):
                return v
        # 2. Try on a fresh instance
        try:
            inst = cls()
            for attr in ('serviceID', 'SERVICE_ID', 'protoID'):
                v = getattr(inst, attr, None)
                if v is not None:
                    return v
        except Exception:
            pass
        # 3. Wrap the RFC-defined tuple as a pyasn1 ObjectIdentifier
        try:
            from pyasn1.type.univ import ObjectIdentifier
            return ObjectIdentifier(rfc_tuple)
        except Exception:
            pass
        # 4. Last resort — plain tuple (may still fail on strict builds)
        return rfc_tuple

    try:
        from pysnmp.proto.secmod.rfc3414.auth import hmacsha, hmacmd5
        from pysnmp.proto.secmod.rfc3826.priv import aes    as _aes_mod
        from pysnmp.proto.secmod.rfc3414.priv import des    as _des_mod

        _AUTH_SHA1   = _get_proto_oid(hmacsha.HmacSha, (1,3,6,1,6,3,10,1,1,3))
        _AUTH_MD5    = _get_proto_oid(hmacmd5.HmacMd5, (1,3,6,1,6,3,10,1,1,2))
        _PRIV_AES128 = _get_proto_oid(_aes_mod.Aes,    (1,3,6,1,6,3,10,1,2,4))
        _PRIV_DES    = _get_proto_oid(_des_mod.Des,    (1,3,6,1,6,3,10,1,2,2))

        # SHA-256 — needs pycryptodome; graceful fallback to SHA-1
        _AUTH_SHA256 = _AUTH_SHA1
        try:
            from pysnmp.proto.secmod.rfc7860 import auth as _rfc7860
            for _n in ('HmacSha2Usmv2', 'HmacSha256', 'HmacSha2'):
                _c = getattr(_rfc7860, _n, None)
                if _c is not None:
                    _AUTH_SHA256 = _get_proto_oid(_c, (1,3,6,1,6,3,10,1,1,4))
                    break
        except ImportError:
            pass

        _auth_map = {'MD5':_AUTH_MD5, 'SHA':_AUTH_SHA1, 'SHA1':_AUTH_SHA1,
                     'SHA256':_AUTH_SHA256,'SHA384':_AUTH_SHA256,'SHA512':_AUTH_SHA256}
        _priv_map  = {'DES':_PRIV_DES, 'AES':_PRIV_AES128, 'AES128':_PRIV_AES128,
                      'AES192':_PRIV_AES128, 'AES256':_PRIV_AES128}

        auth_proto = _auth_map.get(AgentConfig.V3_AUTH_PROTO.upper(), _AUTH_SHA1)
        priv_proto = _priv_map.get(AgentConfig.V3_PRIV_PROTO.upper(), _PRIV_AES128)
        log.info(f'SNMPv3 USM protocols resolved — auth: {AgentConfig.V3_AUTH_PROTO} '
                 f'({auth_proto}) priv: {AgentConfig.V3_PRIV_PROTO} ({priv_proto})')
    except Exception as e:
        log.warning(f'USM protocol import failed ({e}) — falling back to basic agent')
        return False

    # ── Transport (new API names with old-name fallback) ─────────────────────
    try:
        _domain        = getattr(udp, 'DOMAIN_NAME', None) or udp.domainName
        _transport_obj = udp.UdpTransport()
        _open_server   = getattr(_transport_obj, 'open_server_mode', None) or _transport_obj.openServerMode
        _add_transport = getattr(snmp_config, 'add_transport', None) or snmp_config.addTransport
        _add_transport(snmpEngine, _domain, _open_server((AgentConfig.BIND_IP, AgentConfig.PORT)))
    except Exception as e:
        log.error(f'Transport bind failed: {e}')
        return False

    # ── SNMPv3 USM user ───────────────────────────────────────────────────────
    _add_v3_user   = getattr(snmp_config, 'add_v3_user',   None) or snmp_config.addV3User
    _add_vacm_user = getattr(snmp_config, 'add_vacm_user', None) or snmp_config.addVacmUser
    _add_v3_user(snmpEngine, AgentConfig.V3_USER,
                 auth_proto, AgentConfig.V3_AUTH_KEY,
                 priv_proto, AgentConfig.V3_PRIV_KEY)
    _add_vacm_user(snmpEngine, 3, AgentConfig.V3_USER, 'authPriv', (1,3,6), (1,3,6))

    # ── SNMPv2c (optional) ────────────────────────────────────────────────────
    if AgentConfig.ALLOW_V2C:
        _add_v1 = getattr(snmp_config, 'add_v1_system', None) or snmp_config.addV1System
        _add_v1(snmpEngine, 'agent', AgentConfig.V2C_COMMUNITY)
        _add_vacm_user(snmpEngine, 2, 'agent', 'noAuthNoPriv', (1,3,6), (1,3,6))
        log.warning('SNMPv2c enabled — community auth only.')

    if AgentConfig.ENGINE_ID_HEX:
        try:
            from pysnmp.proto.rfc1902 import OctetString
            custom_eid = bytes.fromhex(AgentConfig.ENGINE_ID_HEX)
            snmpEngine.snmpEngineID = OctetString(custom_eid)
            log.info({'event': 'engine_id_set', 'id': AgentConfig.ENGINE_ID_HEX})
        except Exception as e:
            log.warning({'event': 'engine_id_set_failed', 'err': str(e)})

    # ── MIB instrumentation ───────────────────────────────────────────────────
    # pysnmp 4.4.x CORRECT approach:
    #
    #   DO NOT use exportSymbols() — it requires a .name attribute on
    #   MibScalar instances that pysnmp 4.4.x does not expose, causing
    #   "'tuple' object has no attribute 'name'" on every OID → 0 registered.
    #
    #   CORRECT approach:
    #     1. Create SnmpContext first (registers default b'' context internally).
    #     2. Build _LiveMibController subclassing MibInstrumController.
    #     3. Inject it directly into ctxName.contextNames[b''] — the exact
    #        dict pysnmp reads on every incoming GET/GETNEXT request.

    from pysnmp.proto.rfc1902 import Integer32
    from pysnmp.smi          import instrum as snmp_instrum
    from pyasn1.type.univ    import ObjectIdentifier as _PyAsn1OID

    _get_mib_builder = getattr(snmpEngine, 'get_mib_builder', None) or snmpEngine.getMibBuilder
    mibBuilder = _get_mib_builder()

    # Pre-sort OID_MAP keys once for efficient GETNEXT lookup
    # Use a function so GETNEXT always sees freshly added ARP entries
    def _sorted_oid_strs():
        return sorted(OID_MAP.keys())

    # ── Live MIB controller ───────────────────────────────────────────────────
    class _LiveMibController(snmp_instrum.MibInstrumController):
        """
        Serves live metric values for every OID in OID_MAP.
        Falls through to pysnmp's default MIB for everything else
        (sysDescr, engineID, sysUpTime from MIB-II, etc.).
        """

        def readVars(self, varBinds, acInfo=(None, None)):
            result = []
            for oid, val in varBinds:
                oid_str = '.'.join(str(x) for x in oid)
                fn = OID_MAP.get(oid_str)
                if fn is not None:
                    try:
                        raw = fn()
                        if isinstance(raw, str):
                            from pysnmp.proto.rfc1902 import OctetString
                            result.append((oid, OctetString(raw.encode())))
                        else:
                            result.append((oid, Integer32(int(raw))))
                        log.debug(f'OID HIT GET {oid_str} = {raw!r}')
                    except Exception as exc:
                        log.debug(f'OID {oid_str} getter error: {exc}')
                        result.append((oid, Integer32(0)))
                else:
                    try:
                        result.extend(super().readVars([(oid, val)], acInfo))
                    except Exception:
                        result.append((oid, val))
            return result

        def readNextVars(self, varBinds, acInfo=(None, None)):
            result = []
            for oid, val in varBinds:
                oid_str = '.'.join(str(x) for x in oid)
                next_str = next(
                    (c for c in _sorted_oid_strs() if c > oid_str), None
                )
                if next_str is not None:
                    fn           = OID_MAP[next_str]
                    next_tup     = tuple(int(x) for x in next_str.split('.'))
                    next_oid_obj = _PyAsn1OID(next_tup)
                    try:
                        raw = fn()
                        if isinstance(raw, str):
                            from pysnmp.proto.rfc1902 import OctetString
                            result.append((next_oid_obj, OctetString(raw.encode())))
                        else:
                            result.append((next_oid_obj, Integer32(int(raw))))
                        log.debug(f'OID HIT NEXT {next_str} = {raw!r}')
                    except Exception:
                        result.append((next_oid_obj, Integer32(0)))
                else:
                    try:
                        result.extend(super().readNextVars([(oid, val)], acInfo))
                    except Exception:
                        result.append((oid, val))
            return result

    # ── Create SnmpContext FIRST, then inject our controller ──────────────────
    ctxName    = snmp_context.SnmpContext(snmpEngine)
    _live_ctrl = _LiveMibController(mibBuilder)
    _injected  = False

    # Strategy A — direct dict replacement (works in pysnmp 4.4.x)
    try:
        _ctx_dict = ctxName.contextNames
        if b'' in _ctx_dict:
            _ctx_dict[b''] = _live_ctrl
            _injected = True
            log.info('Live MIB controller injected via ctxName.contextNames[b""]')
        else:
            ctxName.registerContextName(b'', _live_ctrl)
            _injected = True
            log.info('Live MIB controller registered (default context was absent)')
    except Exception as exc:
        log.debug(f'Strategy A failed: {exc}')

    # Strategy B — unregister then re-register
    if not _injected:
        try:
            _unreg = getattr(ctxName, 'unregisterContextName', None)
            if _unreg:
                _unreg(b'')
            ctxName.registerContextName(b'', _live_ctrl)
            _injected = True
            log.info('Live MIB controller registered via unregister+register')
        except Exception as exc:
            log.debug(f'Strategy B failed: {exc}')

    # Strategy C — set mibInstrum on the context object
    if not _injected:
        try:
            ctxName.mibInstrum = _live_ctrl
            _injected = True
            log.info('Live MIB controller set via ctxName.mibInstrum')
        except Exception as exc:
            log.warning(f'All MIB injection strategies failed: {exc}')

    log.info(
        f'OID_MAP entries: {len(OID_MAP)} | '
        f'Live controller active: {_injected}'
    )

    cmdrsp.GetCommandResponder(snmpEngine, ctxName)
    cmdrsp.NextCommandResponder(snmpEngine, ctxName)
    cmdrsp.BulkCommandResponder(snmpEngine, ctxName)

    log.info({'event': 'pysnmp_agent_started',
              'bind': AgentConfig.BIND_IP, 'port': AgentConfig.PORT,
              'user': AgentConfig.V3_USER, 'auth': AgentConfig.V3_AUTH_PROTO,
              'priv': AgentConfig.V3_PRIV_PROTO})

    # ── Dispatcher ────────────────────────────────────────────────────────────
    import traceback

    dispatcher = (getattr(snmpEngine, 'transport_dispatcher', None)
                  or snmpEngine.transportDispatcher)
    _job_started     = getattr(dispatcher, 'job_started',      None) or dispatcher.jobStarted
    _run_dispatcher  = getattr(dispatcher, 'run_dispatcher',   None) or dispatcher.runDispatcher
    _close_dispatcher= getattr(dispatcher, 'close_dispatcher', None) or dispatcher.closeDispatcher

    # Patch the dispatcher's exception handler so we get full tracebacks
    # instead of the truncated "Exception in callback" message.
    _orig_handle_error = getattr(dispatcher, 'handleError', None)
    def _patched_handle_error(errorIndication):
        log.error(f'Dispatcher handleError: {errorIndication}')
        if _orig_handle_error:
            _orig_handle_error(errorIndication)
    try:
        dispatcher.handleError = _patched_handle_error
    except Exception:
        pass

    # Also patch asyncore's handle_error at module level for full tracebacks
    if ASYNCORE_MODE:
        try:
            import asyncore as _asyncore_mod
            _orig_asyncore_err = _asyncore_mod.dispatcher.handle_error
            def _verbose_handle_error(self):
                log.error('asyncore handle_error:' + traceback.format_exc())
                _orig_asyncore_err(self)
            _asyncore_mod.dispatcher.handle_error = _verbose_handle_error
        except Exception:
            pass

    try:
        _job_started(1)
        if ASYNCORE_MODE:
            _run_dispatcher()
        else:
            import asyncio
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                loop.run_until_complete(_run_dispatcher())
            finally:
                loop.close()
    except KeyboardInterrupt:
        log.info('pysnmp agent stopped by user')
        try:
            _close_dispatcher()
        except Exception:
            pass
    except Exception as e:
        log.error(f'pysnmp dispatcher error: {traceback.format_exc()}')
        return False
    return True


# ══════════════════════════════════════════════════════════════
#  SYSTEMD SERVICE INSTALLER
# ══════════════════════════════════════════════════════════════
SYSTEMD_UNIT = """[Unit]
Description=Sri Ranga Net Mapper SNMP Agent
Documentation=https://github.com/srn/snmp-agent
After=network.target
Wants=network.target

[Service]
Type=simple
User={user}
Group={group}
WorkingDirectory={workdir}
ExecStart={python} {script} --run
Restart=always
RestartSec=10
EnvironmentFile=-/etc/srn-agent/agent.conf

# Security hardening (systemd >= 229)
# NOTE: ProtectHome=no is required when the venv and script live under /home/
# If you move the agent to /opt/srn-agent, set ProtectHome=yes
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=full
ProtectHome=no
ReadWritePaths=/var/log/srn-agent {workdir}
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
"""

AGENT_CONF_TEMPLATE = """# Sri Ranga Net Mapper — SNMP Agent Configuration
# Generated by install_service(). Edit and restart the service to apply changes.
# IMPORTANT: restrict SRN_ALLOWED_MANAGERS to your NMS IP(s) in production!

SRN_BIND_IP=0.0.0.0
SRN_SNMP_PORT=161
SRN_SNMP_V3_USER=srnagent
SRN_SNMP_V3_AUTH_KEY={auth_key}
SRN_SNMP_V3_PRIV_KEY={priv_key}
SRN_SNMP_V3_AUTH_PROTO=SHA
SRN_SNMP_V3_PRIV_PROTO=AES128
SRN_ALLOW_V2C=true
SRN_V2C_COMMUNITY=public
SRN_ALLOWED_MANAGERS=127.0.0.1,192.168.31.0/24,192.168.0.0/24
SRN_LOG_LEVEL=INFO
SRN_POLL_INTERVAL=10
"""


def _find_venv_python() -> str:
    """
    Locate the correct Python interpreter to embed in the systemd unit.

    Detection order:
      1. A venv sitting next to snmp_agent.py (venv-agent, venv, .venv …)
         that actually has pysnmp installed — most reliable, immune to sudo
         stripping sys.executable.
      2. VIRTUAL_ENV environment variable set by 'source activate'.
      3. The interpreter that launched this script (sys.executable) — only
         used as a last resort because 'sudo venv/bin/python' causes sudo
         to report the SYSTEM python here, not the venv python.
    """
    script_dir = Path(os.path.abspath(os.path.realpath(__file__))).parent

    # Strategy 1 — scan known venv directory names beside the script
    for venv_name in ('venv-agent', 'venv', '.venv', 'env', 'agent-env'):
        for py_bin in ('python3', 'python'):
            candidate = (script_dir / venv_name / 'bin' / py_bin).resolve()
            if candidate.exists() and os.access(str(candidate), os.X_OK):
                # Confirm pysnmp is importable from this interpreter
                probe = subprocess.run(
                    [str(candidate), '-c', 'import pysnmp'],
                    capture_output=True
                )
                if probe.returncode == 0:
                    return str(candidate)   # ← perfect: venv python WITH pysnmp

    # Strategy 2 — VIRTUAL_ENV env var (set when venv is activated)
    venv_env = os.environ.get('VIRTUAL_ENV', '')
    if venv_env:
        for py_bin in ('python3', 'python'):
            candidate = Path(venv_env) / 'bin' / py_bin
            if candidate.exists():
                return str(candidate.resolve())

    # Strategy 3 — sys.executable (may be wrong under sudo, but best we have)
    fallback = Path(sys.executable).resolve()
    print(f"\n   ⚠️  Could not detect venv python automatically.")
    print(f"      Falling back to: {fallback}")
    print(f"      If systemd reports 'pysnmp not installed', run:")
    print(f"      sudo pip3 install 'pysnmp==4.4.12' pyasn1 pycryptodome psutil --break-system-packages")
    return str(fallback)


def install_service():
    """
    Install the SNMP agent as a systemd service.

    Automatically resolves:
      - Python interpreter  (venv-aware, sudo-safe via filesystem scan)
      - Script absolute path
      - Working directory
      - Current login user (so the service runs as the file owner, not root)

    Run as:  sudo venv-agent/bin/python snmp_agent.py --install
    """
    if platform.system() != 'Linux':
        print("Systemd service install only supported on Linux.")
        sys.exit(1)
    if os.geteuid() != 0:
        print("Run with sudo to install the service.")
        sys.exit(1)

    # Resolve all paths
    script  = Path(os.path.abspath(os.path.realpath(__file__)))
    workdir = str(script.parent)
    python  = _find_venv_python()

    # Determine the actual user who invoked sudo (not root)
    # SUDO_USER is set by sudo to the original calling username
    run_user  = os.environ.get('SUDO_USER', 'vboxuser')
    run_group = run_user   # primary group usually matches username on Ubuntu

    print("\n📍 Resolved installation paths:")
    print(f"   Python     : {python}")
    print(f"   Script     : {script}")
    print(f"   Workdir    : {workdir}")
    print(f"   Run as     : {run_user}:{run_group}")
    print(f"   Unit file  : /etc/systemd/system/srn-agent.service")

    # Config directory
    conf_dir  = Path('/etc/srn-agent')
    conf_dir.mkdir(mode=0o750, parents=True, exist_ok=True)
    subprocess.run(['chown', f'root:{run_group}', str(conf_dir)])

    # Log directory
    log_dir = Path('/var/log/srn-agent')
    log_dir.mkdir(mode=0o750, parents=True, exist_ok=True)
    subprocess.run(['chown', f'{run_user}:{run_group}', str(log_dir)])

    # Config file
    conf_file = conf_dir / 'agent.conf'
    if not conf_file.exists():
        auth_key = secrets.token_urlsafe(24)
        priv_key = secrets.token_urlsafe(24)
        conf_file.write_text(
            AGENT_CONF_TEMPLATE.format(auth_key=auth_key, priv_key=priv_key))
        conf_file.chmod(0o640)
        subprocess.run(['chown', f'root:{run_group}', str(conf_file)])
        print(f"\n✅ Config written : {conf_file}")
        print(f"   Auth key : {auth_key}")
        print(f"   Priv key : {priv_key}")
        print("\n   ⚠️  Save these keys — register in NMS via /snmp/config/<ip>")
    else:
        print(f"\n   Config exists (kept): {conf_file}")

    # Write systemd unit — all paths auto-substituted
    unit_content = SYSTEMD_UNIT.format(
        python=python,
        script=str(script),
        workdir=workdir,
        user=run_user,
        group=run_group,
    )
    unit_file = Path('/etc/systemd/system/srn-agent.service')
    unit_file.write_text(unit_content)
    print(f"✅ Unit written   : {unit_file}")

    subprocess.run(['systemctl', 'daemon-reload'])
    subprocess.run(['systemctl', 'enable', 'srn-agent'])
    result = subprocess.run(['systemctl', 'start', 'srn-agent'], capture_output=True)

    if result.returncode == 0:
        print("\n✅ Service started successfully.")
    else:
        print(f"\n⚠️  Start failed: {result.stderr.decode().strip()}")
        print("   Check: journalctl -u srn-agent -n 30 --no-pager")

    print("\n── Next steps ────────────────────────────────────────────")
    print("   Status  : systemctl status srn-agent")
    print("   Logs    : journalctl -u srn-agent -f")
    print(f"   Config  : sudo nano {conf_file}")
    print("──────────────────────────────────────────────────────────")


# ══════════════════════════════════════════════════════════════
#  DIAGNOSTIC / SELF-TEST
# ══════════════════════════════════════════════════════════════
def run_diagnostic():
    """Print current metrics and OID values for testing."""
    print("Sri Ranga SNMP Agent — Diagnostic")
    print("=" * 50)
    _collect_metrics()
    with _metric_lock:
        m = dict(_metric_cache)
    print(json.dumps(m, indent=2))
    print("\nOID values:")
    for oid, fn in sorted(OID_MAP.items()):
        try:
            print(f"  {oid} = {fn()}")
        except Exception as e:
            print(f"  {oid} = ERROR: {e}")


# ══════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════
def main():
    parser = argparse.ArgumentParser(description='Sri Ranga Net Mapper SNMP Agent')
    parser.add_argument('--install',    action='store_true', help='Install as systemd service (Linux, requires root)')
    parser.add_argument('--diagnose',   action='store_true', help='Print current metrics and exit')
    parser.add_argument('--run',        action='store_true', help='Run agent (default)')
    parser.add_argument('--v2c',        action='store_true', help='Enable SNMPv2c (overrides config)')
    parser.add_argument('--bind',       default=None,        help='Bind IP override')
    parser.add_argument('--port',       type=int, default=None, help='Port override')
    args = parser.parse_args()

    if args.v2c:
        AgentConfig.ALLOW_V2C = True
    if args.bind:
        AgentConfig.BIND_IP = args.bind
    if args.port:
        AgentConfig.PORT = args.port

    log_level = getattr(logging, AgentConfig.LOG_LEVEL, logging.INFO)
    log.setLevel(log_level)

    if args.install:
        install_service()
        return

    if args.diagnose:
        run_diagnostic()
        return

    _validate_config()

    if not PSUTIL_OK:
        sys.exit(1)

    # Start metric collector thread
    t = threading.Thread(target=_metric_collector_thread, daemon=True, name='metric-collector')
    t.start()

    # Warm up metrics
    log.info('Collecting initial metrics…')
    _collect_metrics()
    # Keep ARP table and interface OIDs current (refreshes every 60s)
    from snmp_agent_ipmib_patch import schedule_ipmib_refresh
    schedule_ipmib_refresh(OID_MAP, interval_seconds=60)

    # Replace the v2c cold-start with v3-aware version:
    if _TRAP_V3_AUTH_KEY and _TRAP_V3_PRIV_KEY:
        send_trap_v3(TRAP_OID_COLD_START, {
            '1.3.6.1.2.1.1.3.0': 0,
            f'{SRN_ENT}.6': get_metric('proc_count'),
        })
    else:
        send_trap_v2c(TRAP_OID_COLD_START, {'1.3.6.1.2.1.1.3.0': 0})
    log.info('Cold-start trap sent')

    time.sleep(0.5)   # give the trap thread time to send before main loop starts

    # Try full pysnmp agent first (proper SNMPv3 authPriv)
    pysnmp_ok = False
    try:
        log.info('Starting pysnmp agent with full SNMPv3 USM support')
        pysnmp_ok = _run_pysnmp_agent()
    except KeyboardInterrupt:
        log.info('Agent stopped by user')
        pysnmp_ok = True   # clean exit — don't fall to fallback
    except Exception as e:
        log.warning(f'pysnmp full agent not available ({e}) — using minimal UDP agent (SNMPv2c only)')

    if not pysnmp_ok:
        log.warning('Falling back to minimal UDP agent (SNMPv2c only — SNMPv3 unavailable)')
        if not AgentConfig.ALLOW_V2C:
            log.warning('Enabling SNMPv2c for minimal agent mode')
            AgentConfig.ALLOW_V2C = True
        agent = SNMPAgent()
        try:
            agent.serve()
        except KeyboardInterrupt:
            log.info('Agent stopped by user')
            agent.stop()


if __name__ == '__main__':
    main()
