"""
shared/topology.py
==================
Lightweight LLDP/CDP/ARP neighbour collection for the collector agent.
Runs locally inside the remote site — results are uploaded to central.
"""
from __future__ import annotations
import logging
import subprocess
import socket
import re

log = logging.getLogger("srn.collector.topology")


def _run(cmd: list[str], timeout: int = 10) -> str:
    """Run a shell command and return stdout. Returns '' on failure."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout or ''
    except Exception as e:
        log.debug(f"cmd {cmd[0]} failed: {e}")
        return ''


# ── ARP table collection (works on Linux/Mac/Windows) ────────────────────────

def arp_collect(local_ip: str) -> list[dict]:
    """
    Read the local ARP table and return neighbour dicts.
    This is the most reliable method for home/SMB networks.
    Format: {'source': 'arp', 'remote_ip': '...', 'remote_id': 'mac'}
    """
    neighbours = []
    
    # Linux: parse /proc/net/arp directly (most reliable)
    try:
        with open('/proc/net/arp') as f:
            lines = f.readlines()[1:]  # skip header
        for line in lines:
            parts = line.split()
            if len(parts) >= 4:
                ip  = parts[0]
                mac = parts[3]
                # Skip incomplete entries (00:00:00:00:00:00)
                if mac and mac != '00:00:00:00:00:00' and ip != local_ip:
                    neighbours.append({
                        'source':      'arp',
                        'remote_ip':   ip,
                        'remote_id':   mac,
                        'remote_name': _reverse_dns(ip),
                        'local_port':  None,
                    })
        if neighbours:
            log.info(f"arp_collect: found {len(neighbours)} neighbours from /proc/net/arp")
            return neighbours
    except Exception:
        pass

    # Fallback: run 'arp -a' command (Linux/Mac/Windows)
    out = _run(['arp', '-a'])
    for line in out.splitlines():
        # Match: hostname (IP) at MAC
        m = re.search(r'\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([\da-f:]+)', line, re.I)
        if m:
            ip, mac = m.group(1), m.group(2)
            if ip != local_ip and mac not in ('(incomplete)', '<incomplete>'):
                neighbours.append({
                    'source':      'arp',
                    'remote_ip':   ip,
                    'remote_id':   mac,
                    'remote_name': _reverse_dns(ip),
                    'local_port':  None,
                })

    log.info(f"arp_collect: found {len(neighbours)} neighbours from arp -a")
    return neighbours


# ── LLDP collection via lldpctl (if lldpd is installed) ──────────────────────

def lldp_collect_local() -> list[dict]:
    """
    Query lldpctl for LLDP neighbour data.
    Only works if lldpd is installed on the collector host.
    For managed switches: they advertise themselves via LLDP.
    """
    neighbours = []

    # Try lldpctl -f keyvalue (most parseable format)
    out = _run(['lldpctl', '-f', 'keyvalue'])
    if not out:
        # Try lldpcli show neighbors
        out = _run(['lldpcli', 'show', 'neighbors'])
    if not out:
        log.debug("lldp_collect_local: lldpctl not available")
        return []

    # Parse keyvalue output:
    # lldp.eth0.port.ifname=GigabitEthernet1/0/1
    # lldp.eth0.chassis.mgmt-ip=192.168.31.1
    # lldp.eth0.chassis.name=Switch-A
    current: dict = {}
    for line in out.splitlines():
        if '=' not in line:
            continue
        key, _, val = line.partition('=')
        key = key.strip().lower()
        val = val.strip()

        if 'mgmt-ip' in key:
            current['remote_ip'] = val
        elif 'chassis.name' in key or 'chassis.descr' in key:
            current.setdefault('remote_name', val)
        elif 'port.ifname' in key or 'port.id' in key:
            current['local_port'] = val
        elif 'chassis.mac' in key or 'chassis.id' in key:
            current['remote_id'] = val

        # Each interface block ends when we have enough data
        if current.get('remote_ip'):
            neighbours.append({
                'source':      'lldp',
                'remote_ip':   current.get('remote_ip'),
                'remote_id':   current.get('remote_id', ''),
                'remote_name': current.get('remote_name', ''),
                'local_port':  current.get('local_port'),
            })
            current = {}

    log.info(f"lldp_collect_local: found {len(neighbours)} LLDP neighbours")
    return neighbours


# ── Reverse DNS helper ────────────────────────────────────────────────────────

def _reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ''


# ── Combined collection ───────────────────────────────────────────────────────

def collect_neighbours(local_ip: str) -> list[dict]:
    """
    Run all available neighbour discovery methods and return combined results.
    ARP always runs. LLDP runs only if lldpd is available.
    """
    neighbours = []

    # ARP — always available, gives inferred_arp confidence
    try:
        neighbours += arp_collect(local_ip)
    except Exception as e:
        log.warning(f"arp_collect failed: {e}")

    # LLDP — gives confirmed_lldp confidence if available
    try:
        lldp = lldp_collect_local()
        if lldp:
            neighbours += lldp
    except Exception as e:
        log.debug(f"lldp_collect_local failed: {e}")

    # Deduplicate by remote_ip (keep highest confidence — lldp > arp)
    seen: dict[str, dict] = {}
    rank = {'lldp': 0, 'cdp': 1, 'arp': 2, 'mac': 3}
    for nb in neighbours:
        ip = nb.get('remote_ip', '')
        if not ip:
            continue
        existing = seen.get(ip)
        if existing is None:
            seen[ip] = nb
        else:
            if rank.get(nb['source'], 99) < rank.get(existing['source'], 99):
                seen[ip] = nb

    return list(seen.values())
