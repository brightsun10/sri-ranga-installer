"""
shared/snmp.py — Sri Ranga Net Mapper Shared SNMP Logic
========================================================
Thin facade over the central appconf.snmp module.
Collector agents import this; the central server imports appconf.snmp.

In COLLECTOR mode (appconf not importable), this module provides
self-contained SNMPv2c/v3 polling functions that mirror the central
server's behaviour without any Flask/Redis/SocketIO dependencies.
"""

from __future__ import annotations
import logging
import os
import time
from typing import Optional

log = logging.getLogger("srn.shared.snmp")

# ── Try central server imports first ──────────────────────────────────
try:
    from appconf.snmp import (
        SNMP_AVAILABLE,
        snmp_get_uptime,
        snmp_get_metrics,
        snmp_get_single,
        snmp_get_string,
        snmp_get_system_info,
        snmp_get_bandwidth_bps,
        _get_snmp_transport,
    )
    _CENTRAL_MODE = True
    log.debug("shared.snmp: running in CENTRAL mode (appconf.snmp available)")
except ImportError:
    _CENTRAL_MODE = False
    log.debug("shared.snmp: running in COLLECTOR mode (standalone SNMP)")

    # ── Collector-mode implementations ────────────────────────────────

    try:
        from pysnmp.hlapi import (
            getCmd, nextCmd, SnmpEngine, CommunityData, UsmUserData,
            UdpTransportTarget, ContextData, ObjectType, ObjectIdentity,
        )
        from pysnmp.proto.secmod.rfc3414.auth import hmacsha as _hmacsha_mod
        from pysnmp.proto.secmod.rfc3414.auth import hmacmd5 as _hmacmd5_mod
        from pysnmp.proto.secmod.rfc3826.priv import aes    as _aes_mod
        from pysnmp.proto.secmod.rfc3414.priv import des    as _des_mod

        usmHMACSHAAuthProtocol = _hmacsha_mod.HmacSha
        usmHMACMD5AuthProtocol = _hmacmd5_mod.HmacMd5
        usmAesCfb128Protocol   = _aes_mod.Aes
        usmDESPrivProtocol     = _des_mod.Des
        usmHMACSHA256AuthProtocol = usmHMACSHAAuthProtocol
        try:
            from pysnmp.proto.secmod.rfc7860 import auth as _rfc7860_mod
            for _name in ("HmacSha2Usmv2", "HmacSha256", "HmacSha2"):
                _cls = getattr(_rfc7860_mod, _name, None)
                if _cls:
                    usmHMACSHA256AuthProtocol = _cls
                    break
        except ImportError:
            pass

        SNMP_AVAILABLE = True
    except ImportError:
        SNMP_AVAILABLE = False

    # Per-IP counter cache for bandwidth calculation
    _bw_prev: dict = {}

    def _build_transport(ip: str, cfg: dict):
        """Build pysnmp transport + auth objects from config dict."""
        timeout = int(cfg.get("timeout", int(os.environ.get("SNMP_TIMEOUT", 2))))
        retries = int(cfg.get("retries", int(os.environ.get("SNMP_RETRIES", 1))))
        port    = int(cfg.get("port", 161))
        target  = UdpTransportTarget((ip, port), timeout=timeout, retries=retries)

        version = cfg.get("version", "v2c")
        if version == "v3" and UsmUserData is not None:
            _auth_map = {
                "MD5":    usmHMACMD5AuthProtocol,
                "SHA":    usmHMACSHAAuthProtocol,
                "SHA1":   usmHMACSHAAuthProtocol,
                "SHA256": usmHMACSHA256AuthProtocol,
            }
            _priv_map = {
                "DES":    usmDESPrivProtocol,
                "AES":    usmAesCfb128Protocol,
                "AES128": usmAesCfb128Protocol,
            }
            auth_proto = _auth_map.get(cfg.get("auth_proto", "SHA").upper(), usmHMACSHAAuthProtocol)
            priv_proto = _priv_map.get(cfg.get("priv_proto", "AES128").upper(), usmAesCfb128Protocol)

            if cfg.get("priv_key"):
                auth = UsmUserData(
                    cfg["username"],
                    authKey=cfg["auth_key"],
                    privKey=cfg["priv_key"],
                    authProtocol=auth_proto,
                    privProtocol=priv_proto,
                )
            elif cfg.get("auth_key"):
                auth = UsmUserData(
                    cfg["username"],
                    authKey=cfg["auth_key"],
                    authProtocol=auth_proto,
                )
            else:
                auth = UsmUserData(cfg["username"])
        else:
            auth = CommunityData(cfg.get("community", "public"), mpModel=1)

        return target, auth

    def snmp_get_single(ip: str, oid: str, cfg: Optional[dict] = None) -> Optional[int]:
        if not SNMP_AVAILABLE:
            return None
        cfg = cfg or {"version": "v2c", "community": "public"}
        target, auth = _build_transport(ip, cfg)
        try:
            for ei, es, _, vb in getCmd(
                SnmpEngine(), auth, target,
                ContextData(), ObjectType(ObjectIdentity(oid)),
            ):
                if ei or es:
                    return None
                val = vb[0][1]
                if "NoSuch" in val.__class__.__name__ or "EndOf" in val.__class__.__name__:
                    return None
                try:
                    return int(val)
                except (TypeError, ValueError):
                    return None
        except Exception as e:
            log.debug("SNMP GET %s %s: %s", ip, oid, e)
            return None

    def snmp_get_string(ip: str, oid: str, cfg: Optional[dict] = None) -> Optional[str]:
        if not SNMP_AVAILABLE:
            return None
        cfg = cfg or {"version": "v2c", "community": "public"}
        target, auth = _build_transport(ip, cfg)
        try:
            for ei, es, _, vb in getCmd(
                SnmpEngine(), auth, target,
                ContextData(), ObjectType(ObjectIdentity(oid)),
            ):
                if ei or es:
                    return None
                try:
                    return str(vb[0][1].prettyPrint())
                except Exception:
                    return str(vb[0][1])
        except Exception:
            return None

    def snmp_get_uptime(ip: str, cfg: Optional[dict] = None) -> Optional[str]:
        val = snmp_get_single(ip, "1.3.6.1.2.1.1.3.0", cfg)
        if val is None:
            val_s = snmp_get_single(ip, "1.3.6.1.4.1.99999.1.11", cfg)
            if val_s is None:
                return None
            s = int(val_s)
        else:
            s = val // 100
        return f"{s // 86400}d {(s % 86400) // 3600}h {(s % 3600) // 60}m"

    def snmp_get_metrics(ip: str, cfg: Optional[dict] = None) -> Optional[dict]:
        """Collector-mode SNMP metrics (no Redis/SocketIO)."""
        if not SNMP_AVAILABLE:
            return None
        cfg = cfg or {"version": "v2c", "community": "public"}

        cpu = None
        cpu_idle = snmp_get_single(ip, "1.3.6.1.4.1.2021.11.11.0", cfg)
        if cpu_idle is not None:
            cpu = max(0.0, min(100.0, 100.0 - float(cpu_idle)))
        if cpu is None:
            cpu_load = snmp_get_single(ip, "1.3.6.1.2.1.25.3.3.1.2.1", cfg)
            if cpu_load is not None:
                cpu = float(cpu_load)

        mem_pct = None
        mem_total = snmp_get_single(ip, "1.3.6.1.4.1.2021.4.5.0", cfg)
        mem_avail = snmp_get_single(ip, "1.3.6.1.4.1.2021.4.6.0", cfg)
        if mem_total and mem_avail and mem_total > 0:
            mem_pct = max(0.0, min(100.0, (1 - mem_avail / mem_total) * 100))

        if cpu is None and mem_pct is None:
            return None

        return {
            "cpu":           round(cpu or 0.0, 1),
            "memory":        round(mem_pct or 0.0, 1),
            "bandwidth_in":  0,
            "bandwidth_out": 0,
            "latency":       0,
            "source":        "snmp",
        }

    def snmp_get_system_info(ip: str, cfg: Optional[dict] = None) -> dict:
        """Retrieve MIB-II System group OIDs."""
        if not SNMP_AVAILABLE:
            return {}
        cfg = cfg or {"version": "v2c", "community": "public"}
        MIB2_SYS = {
            "sysDescr":    "1.3.6.1.2.1.1.1.0",
            "sysName":     "1.3.6.1.2.1.1.5.0",
            "sysLocation": "1.3.6.1.2.1.1.6.0",
            "sysContact":  "1.3.6.1.2.1.1.4.0",
        }
        result = {}
        for name, oid in MIB2_SYS.items():
            val = snmp_get_string(ip, oid, cfg)
            if val is not None:
                result[name] = val
        return result


# ── Unified poll function (works in both modes) ───────────────────────

def poll_device(ip: str, cfg: Optional[dict] = None) -> dict:
    """
    Poll a device for SNMP metrics, system info, and uptime.
    Works in both CENTRAL and COLLECTOR modes.

    Args:
        ip:  Device IP address.
        cfg: SNMP config dict. In CENTRAL mode this is ignored (fetched from Redis).

    Returns:
        dict with keys: uptime, metrics, sysinfo, reachable (bool).
    """
    result: dict = {"ip": ip, "reachable": False, "uptime": None, "metrics": None, "sysinfo": {}}

    if not SNMP_AVAILABLE:
        return result

    try:
        if _CENTRAL_MODE:
            # Central server: cfg comes from Redis via snmp_config_db
            uptime  = snmp_get_uptime(ip)
            metrics = snmp_get_metrics(ip)
            sysinfo = snmp_get_system_info(ip)
        else:
            uptime  = snmp_get_uptime(ip, cfg)
            metrics = snmp_get_metrics(ip, cfg)
            sysinfo = snmp_get_system_info(ip, cfg)

        if uptime or metrics:
            result["reachable"] = True
        result["uptime"]  = uptime
        result["metrics"] = metrics
        result["sysinfo"] = sysinfo or {}
    except Exception as e:
        log.debug("poll_device %s failed: %s", ip, e)

    return result
