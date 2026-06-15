"""
shared/scanning.py — Sri Ranga Net Mapper Shared Scanning Logic
===============================================================
Thin wrapper around the existing appconf.scanning module.
Collector agents import THIS module; the central server continues
to import appconf.scanning directly — zero duplication.

When running in COLLECTOR mode (no Flask/SocketIO), pass a
callback instead of a socketio instance so progress events are
forwarded to the central server via HTTP.
"""

from __future__ import annotations
import ipaddress
import logging
import platform
import re
import subprocess
from datetime import datetime
from typing import Callable, Optional

log = logging.getLogger("srn.shared.scanning")

# ── Try to import central server modules (will fail in collector context) ──
try:
    from appconf.scanning import (
        run_scan,
        refresh_statuses,
        arp_scan_platform,
        get_tunnel_ip_or_local,
    )
    _CENTRAL_MODE = True
except ImportError:
    _CENTRAL_MODE = False


# ═══════════════════════════════════════════════════════════════
#  COLLECTOR-SAFE IMPLEMENTATIONS
#  These mirror the central server logic without Flask dependencies.
# ═══════════════════════════════════════════════════════════════

def collector_arp_scan(ip_range: str) -> dict[str, str]:
    """
    ARP scan suitable for collector agents (no Flask context).
    Returns {ip: mac} mapping.
    """
    arp_map = {}
    try:
        
        arp_map = {}
        if platform.system() == 'Windows':
            try:
                from scapy.all import ARP, Ether, srp
                import ipaddress
                network = ipaddress.ip_network(ip_range, strict=False)
                # Broadcast ARP request
                arp_req = ARP(pdst=str(network))
                broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
                packet = broadcast / arp_req
                answered = srp(
                    packet,
                    timeout=2,
                    verbose=0
                )[0]
                for sent, received in answered:
                    ip_s = received.psrc
                    mac  = received.hwsrc.upper()
                    try:
                        ip_obj = ipaddress.ip_address(ip_s)
                        # Strict subnet validation
                        if ip_obj not in network:
                            continue
                        # Skip network/broadcast
                        if ip_s.endswith('.0') or ip_s.endswith('.255'):
                            continue
                        arp_map[ip_s] = mac
                    except Exception:
                        continue
            except Exception as e:
                print("Scapy ARP scan error:", e)
        else:
            try:
                out = subprocess.check_output(['arp-scan','--localnet'], text=True, timeout=20)
                for m in re.finditer(r'(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:]{17})', out):
                    arp_map[m.group(1)] = m.group(2).upper()
            except Exception:
                out = subprocess.check_output(['arp', '-n'], text=True, timeout=5)
                for m in re.finditer(r'(\d+\.\d+\.\d+\.\d+)\s+\w+\s+([0-9a-fA-F:]{17})', out):
                    arp_map[m.group(1)] = m.group(2).upper()
    except Exception as e:
        log.debug({'event': 'arp_scan_error', 'err': str(e)})
    return arp_map


def collector_ping(ip: str, timeout: int = 2) -> tuple[bool, Optional[str]]:
    """Ping a host. Returns (alive, rtt_str)."""
    try:
        if platform.system() == "Windows":
            cmd = ["ping", "-n", "1", "-w", str(timeout * 1000), ip]
            pat = r"Average = (\d+)ms"
        else:
            cmd = ["ping", "-c", "1", "-W", str(timeout), ip]
            pat = r"time[=<](\d+\.?\d*) ms"
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 1)
        ok = r.returncode == 0
        rtt = None
        if ok:
            m = re.search(pat, r.stdout)
            if m:
                rtt = f"{m.group(1)}ms"
        return ok, rtt
    except Exception:
        return False, None


def collector_resolve_hostname(ip: str) -> str:
    """Resolve hostname, fall back to IP."""
    import socket
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ip


def collector_get_gateway() -> Optional[str]:
    """Get default gateway IP."""
    try:
        if platform.system() == "Windows":
            out = subprocess.check_output(["ipconfig"], text=True, timeout=5)
            m = re.search(r"Default Gateway[.\s]+:\s*([\d.]+)", out)
            return m.group(1) if m else None
        else:
            rc, out, _ = (
                subprocess.run(
                    ["ip", "route", "show", "default"],
                    capture_output=True, text=True, timeout=5,
                ).returncode,
                subprocess.run(
                    ["ip", "route", "show", "default"],
                    capture_output=True, text=True, timeout=5,
                ).stdout,
                None,
            )
            m = re.search(r"via\s+([\d.]+)", out)
            return m.group(1) if m else None
    except Exception:
        return None


def run_collector_scan(
    ip_range: str,
    options: dict,
    progress_callback: Optional[Callable[[int, str], None]] = None,
    snmp_poll_fn: Optional[Callable[[str], Optional[dict]]] = None,
) -> list[dict]:
    """
    Lightweight scan for collector agents.
    Returns list of device dicts suitable for POST /collector/devices.

    Args:
        ip_range:          CIDR or range string.
        options:           {"snmp": bool, "ports": bool}.
        progress_callback: fn(pct, message) for upload progress reporting.
        snmp_poll_fn:      optional fn(ip) -> metrics dict.
    """
    def _emit(pct: int, msg: str):
        if progress_callback:
            try:
                progress_callback(pct, msg)
            except Exception:
                pass
        log.info("scan progress %d%% — %s", pct, msg)

    _emit(2, "Initialising collector scan…")

    try:
        net_obj = ipaddress.ip_network(ip_range, strict=False)
        in_sub = lambda _ip: ipaddress.ip_address(_ip) in net_obj
    except Exception:
        in_sub = lambda _: True

    gw_ip = collector_get_gateway()

    # Phase 1: ARP
    _emit(5, "Phase 1 — ARP scan…")
    arp_map = collector_arp_scan(ip_range)
    log.info("ARP found %d hosts", len(arp_map))
    _emit(20, f"Phase 1 done — {len(arp_map)} hosts via ARP")

    # Phase 2: Nmap ping sweep (optional, skip if nmap unavailable)
    alive_nmap: list[str] = []
    try:
        import nmap
        nm = nmap.PortScanner()
        nm.scan(
            hosts=ip_range,
            arguments="-sn -PE -PS22,80,443 -T4 -n --host-timeout 5s",
        )
        alive_nmap = [h for h in nm.all_hosts() if in_sub(h)]
        log.info("nmap ping found %d hosts", len(alive_nmap))
    except Exception as e:
        log.warning("nmap ping sweep failed: %s", e)

    alive = list({*arp_map.keys(), *alive_nmap})
    _emit(35, f"Phase 2 done — {len(alive)} total unique hosts")

    devices: list[dict] = []
    now_t = datetime.now().isoformat()

    for idx, host in enumerate(alive):
        pct = 35 + int((idx / max(len(alive), 1)) * 50)
        _emit(pct, f"Processing {host} ({idx + 1}/{len(alive)})")

        alive_flag, rtt = collector_ping(host, timeout=2)
        if not alive_flag and host not in arp_map:
            continue

        hostname = collector_resolve_hostname(host)
        mac = arp_map.get(host, "—")
        dev_id = f"dev-{host.replace('.', '-')}"

        dev: dict = {
            "id": dev_id,
            "ip": host,
            "hostname": hostname,
            "status": "up",
            "type": "router" if host == gw_ip else "unknown",
            "mac": mac,
            "vendor": "Unknown",
            "os": "—",
            "openPorts": [],
            "portDetails": {},
            "latency": rtt or "—",
            "uptime": "—",
            "isGateway": host == gw_ip,
            "lastSeen": now_t,
            "firstSeen": now_t,
        }

        # SNMP metrics
        if options.get("snmp") and snmp_poll_fn:
            try:
                metrics = snmp_poll_fn(host)
                if metrics:
                    dev["snmp_metrics"] = metrics
                    dev["uptime"] = metrics.get("uptime", "—")
            except Exception as e:
                log.debug("SNMP failed for %s: %s", host, e)

        devices.append(dev)

    _emit(90, f"Scan complete — {len(devices)} devices found")
    return devices
