"""
snmp_agent_ipmib_patch.py
=========================
Patch to add to snmp_agent.py.

Adds the following OID subtrees to OID_MAP so that snmp_topology.py's
ARP and interface collectors can discover neighbours from this agent:

  RFC 4293  ipNetToPhysicalTable  (.4.35.1.*)   ← ARP table (MAC per IP)
  IF-MIB    ifTable               (.2.2.1.*)    ← interface descriptions + MACs
  IF-MIB    ifXTable              (.31.1.1.1.*) ← HC counters for all interfaces

HOW TO APPLY
------------
1. Copy this file next to snmp_agent.py.

2. In snmp_agent.py, near the top after the OID_MAP dict is defined, add:

      from snmp_agent_ipmib_patch import build_ipmib_oid_map, read_local_arp_table
      OID_MAP.update(build_ipmib_oid_map())

3. Restart the agent:
      sudo systemctl restart srn-agent
   or:
      sudo venv-agent/bin/python snmp_agent.py --run

WHAT THIS EXPOSES
-----------------
After applying, running:
    snmpwalk -v2c -c public <agent-ip> 1.3.6.1.2.1.4.35
    snmpwalk -v2c -c public <agent-ip> 1.3.6.1.2.1.2.2
will return ARP entries and interface info that snmp_topology.py
uses to build topology edges.

NOTE: The snmp_agent uses a simple OID_MAP dict (scalar OIDs only).
The _LiveMibController.readNextVars() walks the sorted OID list, so
table OIDs work correctly as long as each row is registered as a
separate scalar entry — which is exactly what build_ipmib_oid_map()
does (it pre-expands the tables at call time and rebuilds every
POLL_INTERVAL via the refresh thread).
"""

from __future__ import annotations
import socket
import logging
import threading
import time
import ipaddress

log = logging.getLogger("srn-agent")

try:
    import psutil
    _PSUTIL = True
except ImportError:
    _PSUTIL = False

# ─────────────────────────────────────────────────────────────────────────────
# ARP table reader  (/proc/net/arp — Linux only, no root needed)
# ─────────────────────────────────────────────────────────────────────────────

def read_local_arp_table() -> dict[str, str]:
    """
    Read the local ARP cache from /proc/net/arp.
    Returns {ip_str: mac_str} for all reachable neighbours.

    This is the non-SNMP fallback for gateway_arp_collect() in
    snmp_topology.py:

        from snmp_agent_ipmib_patch import read_local_arp_table
        raw = read_local_arp_table()
        neighbours += gateway_arp_collect(gw_ip, devices_db, raw_arp_map=raw)
    """
    result: dict[str, str] = {}
    try:
        with open("/proc/net/arp") as f:
            lines = f.readlines()
        # Header: IP address  HW type  Flags  HW address  Mask  Device
        for line in lines[1:]:
            parts = line.split()
            if len(parts) < 4:
                continue
            ip_str  = parts[0]
            flags   = parts[2]   # 0x0 = incomplete, 0x2 = reachable
            mac_str = parts[3]
            # Skip incomplete / null entries
            if mac_str in ("00:00:00:00:00:00", "") or flags == "0x0":
                continue
            # Skip multicast / broadcast
            try:
                addr = ipaddress.ip_address(ip_str)
                if addr.is_multicast or addr.is_loopback:
                    continue
            except ValueError:
                continue
            result[ip_str] = mac_str.lower()
    except FileNotFoundError:
        log.debug("read_local_arp_table: /proc/net/arp not found (non-Linux?)")
    except Exception as e:
        log.debug(f"read_local_arp_table: {e}")
    return result


# ─────────────────────────────────────────────────────────────────────────────
# Interface info
# ─────────────────────────────────────────────────────────────────────────────

def _get_interfaces() -> list[dict]:
    """
    Return list of {index, name, ip, mac, netmask} for non-loopback ifaces.
    Index starts at 1 (SNMP convention).
    """
    ifaces: list[dict] = []
    if not _PSUTIL:
        return ifaces

    addrs     = psutil.net_if_addrs()
    stats     = psutil.net_if_stats()
    idx       = 1

    for name, addr_list in sorted(addrs.items()):
        if name == "lo":
            continue

        entry: dict = {"index": idx, "name": name, "ip": None, "mac": None, "netmask": None, "up": False}
        idx += 1

        for addr in addr_list:
            if addr.family == socket.AF_INET:
                entry["ip"]      = addr.address
                entry["netmask"] = addr.netmask
            if addr.family == (psutil.AF_LINK if hasattr(psutil, "AF_LINK") else -1):
                entry["mac"] = addr.address.lower().replace("-", ":")

        if name in stats:
            entry["up"] = stats[name].isup

        ifaces.append(entry)

    return ifaces


# ─────────────────────────────────────────────────────────────────────────────
# MAC → SNMP OctetString hex encoding
# SNMP OctetString for a MAC is encoded as 6 decimal octets in the OID,
# and the value is returned as a hex string for snmpwalk display.
# For our simple agent we return it as a plain string — the NMS reads it fine.
# ─────────────────────────────────────────────────────────────────────────────

def _mac_to_snmp_str(mac: str) -> str:
    """Return MAC as colon-hex lowercase string."""
    return mac.lower().replace("-", ":")


# ─────────────────────────────────────────────────────────────────────────────
# RFC 4293 ipNetToPhysicalTable OID builder
#
# OID format:  1.3.6.1.2.1.4.35.1.COL.ifIndex.addrType.addrLen.a.b.c.d
#   COL 1 = ipNetToPhysicalIfIndex   (= ifIndex, Integer)
#   COL 4 = ipNetToPhysicalPhysAddress (MAC OctetString)
#   COL 5 = ipNetToPhysicalLastUpdated (timeticks)
#   COL 6 = ipNetToPhysicalType     (1=other 3=dynamic 4=static 5=local)
#   COL 7 = ipNetToPhysicalState    (1=reachable 2=stale ... 6=incomplete)
#   COL 8 = ipNetToPhysicalRowStatus (1=active)
#
# addrType: 1=IPv4
# addrLen:  4 for IPv4
# ─────────────────────────────────────────────────────────────────────────────

_RFC4293_BASE = "1.3.6.1.2.1.4.35.1"


def _build_rfc4293_oids(arp_table: dict[str, str],
                         ifaces: list[dict]) -> dict[str, object]:
    """
    Expand the ARP table into RFC 4293 scalar OID entries.
    Each ARP entry produces 5 OID rows (one per column).
    """
    oids: dict[str, object] = {}

    # Build IP → ifIndex map from interface list
    ip_to_ifidx: dict[str, int] = {}
    for iface in ifaces:
        if iface.get("ip"):
            ip_to_ifidx[iface["ip"]] = iface["index"]

    # Default ifIndex = 1 when we can't determine the interface
    DEFAULT_IFIDX = 1

    for ip_str, mac_str in arp_table.items():
        try:
            octets = ip_str.split(".")
            if len(octets) != 4:
                continue
            # Row index suffix: ifIndex.1.4.a.b.c.d
            ifidx  = ip_to_ifidx.get(ip_str, DEFAULT_IFIDX)
            # addrType=1 (IPv4), addrLen=4
            row_suffix = f"{ifidx}.1.4.{ip_str}"

            # Col 1: ipNetToPhysicalIfIndex = ifidx (Integer)
            oids[f"{_RFC4293_BASE}.1.{row_suffix}"] = lambda _i=ifidx: _i

            # Col 4: ipNetToPhysicalPhysAddress = MAC string
            # snmpwalk displays this as hex; we return the colon-hex string
            # and the NMS parser handles it
            _mac = _mac_to_snmp_str(mac_str)
            oids[f"{_RFC4293_BASE}.4.{row_suffix}"] = lambda _m=_mac: _m

            # Col 6: type = 3 (dynamic)
            oids[f"{_RFC4293_BASE}.6.{row_suffix}"] = lambda: 3

            # Col 7: state = 1 (reachable) — /proc/net/arp only shows reachable
            oids[f"{_RFC4293_BASE}.7.{row_suffix}"] = lambda: 1

            # Col 8: rowStatus = 1 (active)
            oids[f"{_RFC4293_BASE}.8.{row_suffix}"] = lambda: 1

        except Exception as e:
            log.debug(f"_build_rfc4293_oids: skip {ip_str}: {e}")

    return oids


# ─────────────────────────────────────────────────────────────────────────────
# IF-MIB ifTable  (1.3.6.1.2.1.2.2.1.*)
#
# Columns exposed:
#   .1.N  ifIndex       (Integer)
#   .2.N  ifDescr       (interface name string)
#   .3.N  ifType        (6=ethernetCsmacd, 24=softwareLoopback)
#   .5.N  ifSpeed       (bits/sec, Integer — capped at 2^32-1)
#   .6.N  ifPhysAddress (MAC OctetString)
#   .7.N  ifAdminStatus (1=up 2=down)
#   .8.N  ifOperStatus  (1=up 2=down)
# ─────────────────────────────────────────────────────────────────────────────

_IFTABLE_BASE = "1.3.6.1.2.1.2.2.1"


def _build_iftable_oids(ifaces: list[dict]) -> dict[str, object]:
    oids: dict[str, object] = {}
    for iface in ifaces:
        n   = iface["index"]
        _up = 1 if iface.get("up") else 2
        _mac = iface.get("mac") or "00:00:00:00:00:00"

        oids[f"{_IFTABLE_BASE}.1.{n}"] = lambda _n=n: _n            # ifIndex
        oids[f"{_IFTABLE_BASE}.2.{n}"] = lambda _nm=iface["name"]: _nm  # ifDescr (str)
        oids[f"{_IFTABLE_BASE}.3.{n}"] = lambda: 6                  # ifType = ethernetCsmacd
        oids[f"{_IFTABLE_BASE}.5.{n}"] = lambda: 1000000000         # ifSpeed = 1Gbps
        oids[f"{_IFTABLE_BASE}.6.{n}"] = lambda _m=_mac: _m         # ifPhysAddress
        oids[f"{_IFTABLE_BASE}.7.{n}"] = lambda _u=_up: _u          # ifAdminStatus
        oids[f"{_IFTABLE_BASE}.8.{n}"] = lambda _u=_up: _u          # ifOperStatus
    return oids


# ─────────────────────────────────────────────────────────────────────────────
# IF-MIB ifXTable  (1.3.6.1.2.1.31.1.1.1.*)
#
# Exposes HC counters for ALL interfaces, not just interface #1 as before.
# snmp_topology.py sums across all non-loopback interfaces.
# ─────────────────────────────────────────────────────────────────────────────

_IFXTABLE_BASE = "1.3.6.1.2.1.31.1.1.1"


def _build_ifxtable_oids(ifaces: list[dict]) -> dict[str, object]:
    """Build HC counter OIDs for each interface using live psutil counters."""
    oids: dict[str, object] = {}
    if not _PSUTIL:
        return oids

    for iface in ifaces:
        n    = iface["index"]
        name = iface["name"]

        def _make_rx(iface_name):
            def _rx():
                try:
                    c = psutil.net_io_counters(pernic=True).get(iface_name)
                    return c.bytes_recv if c else 0
                except Exception:
                    return 0
            return _rx

        def _make_tx(iface_name):
            def _tx():
                try:
                    c = psutil.net_io_counters(pernic=True).get(iface_name)
                    return c.bytes_sent if c else 0
                except Exception:
                    return 0
            return _tx

        # Col 6: ifHCInOctets
        oids[f"{_IFXTABLE_BASE}.6.{n}"]  = _make_rx(name)
        # Col 10: ifHCOutOctets
        oids[f"{_IFXTABLE_BASE}.10.{n}"] = _make_tx(name)
        # Col 1: ifName
        oids[f"{_IFXTABLE_BASE}.1.{n}"]  = lambda _nm=name: _nm

    return oids


# ─────────────────────────────────────────────────────────────────────────────
# Main builder — call this once and merge into OID_MAP
# ─────────────────────────────────────────────────────────────────────────────

# Thread-safe lock for OID_MAP refresh
_refresh_lock = threading.Lock()


def build_ipmib_oid_map() -> dict[str, object]:
    """
    Build and return a dict of OID→getter for all IP-MIB and IF-MIB subtrees.
    Merge the result into OID_MAP in snmp_agent.py.

    The ARP table is snapshotted at call time.  Call again (or call
    schedule_ipmib_refresh()) to refresh as neighbours come and go.
    """
    ifaces   = _get_interfaces()
    arp_table = read_local_arp_table()

    log.info({
        "event":      "ipmib_oid_map_built",
        "interfaces": len(ifaces),
        "arp_entries": len(arp_table),
    })

    combined: dict[str, object] = {}
    combined.update(_build_rfc4293_oids(arp_table, ifaces))
    combined.update(_build_iftable_oids(ifaces))
    combined.update(_build_ifxtable_oids(ifaces))

    log.info({"event": "ipmib_oid_count", "count": len(combined)})
    return combined


def schedule_ipmib_refresh(oid_map: dict, interval_seconds: int = 60) -> None:
    """
    Start a background daemon thread that refreshes the IP-MIB OID entries
    in *oid_map* every *interval_seconds*.

    The ARP table changes as devices come and go — refresh keeps it current.

    Usage in snmp_agent.py (after merging OID_MAP):

        from snmp_agent_ipmib_patch import build_ipmib_oid_map, schedule_ipmib_refresh
        OID_MAP.update(build_ipmib_oid_map())
        schedule_ipmib_refresh(OID_MAP, interval_seconds=60)
    """
    def _refresh_loop():
        while True:
            time.sleep(interval_seconds)
            try:
                new_oids = build_ipmib_oid_map()
                with _refresh_lock:
                    # Remove stale IP-MIB keys then add fresh ones
                    stale = [k for k in list(oid_map.keys())
                             if k.startswith(("1.3.6.1.2.1.4.35",
                                              "1.3.6.1.2.1.2.2",
                                              "1.3.6.1.2.1.31"))]
                    for k in stale:
                        del oid_map[k]
                    oid_map.update(new_oids)
                log.info({"event": "ipmib_refreshed", "oid_count": len(new_oids)})
            except Exception as e:
                log.debug(f"ipmib refresh error: {e}")

    t = threading.Thread(target=_refresh_loop, daemon=True, name="ipmib-refresh")
    t.start()
    log.info({"event": "ipmib_refresh_scheduled", "interval": interval_seconds})