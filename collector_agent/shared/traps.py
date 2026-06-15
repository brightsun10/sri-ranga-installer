"""
shared/traps.py — Sri Ranga Net Mapper Shared SNMP Trap Receiver
================================================================
Thin facade over central appconf.snmp trap functionality.
In COLLECTOR mode, received traps are forwarded to the central
server via POST /collector/traps rather than processed locally.
"""

from __future__ import annotations
import logging
import os
import threading
import time
from collections import deque
from datetime import datetime
from typing import Callable, Optional

log = logging.getLogger("srn.shared.traps")

# ── Try central mode ───────────────────────────────────────────────────
try:
    from appconf.snmp import (
        _start_trap_receiver,
        _TRAP_OID_MAP,
        TRAP_RECEIVER_AVAILABLE,
        SNMP_TRAP_PORT,
    )
    _CENTRAL_MODE = True
    log.debug("shared.traps: running in CENTRAL mode")
except ImportError:
    _CENTRAL_MODE = False
    SNMP_TRAP_PORT = int(os.environ.get("SNMP_TRAP_PORT", 1620))
    TRAP_RECEIVER_AVAILABLE = False

    _TRAP_OID_MAP = {
        "1.3.6.1.6.3.1.1.5.1":    ("cold_start",    "info",     "Device cold-started"),
        "1.3.6.1.6.3.1.1.5.3":    ("link_down",     "critical", "Link down"),
        "1.3.6.1.6.3.1.1.5.4":    ("link_up",       "info",     "Link up"),
        "1.3.6.1.4.1.99999.1.100": ("high_cpu",      "warning",  "CPU threshold exceeded"),
        "1.3.6.1.4.1.99999.1.101": ("high_memory",   "warning",  "Memory threshold exceeded"),
        "1.3.6.1.4.1.99999.1.102": ("high_disk",     "warning",  "Disk threshold exceeded"),
        "1.3.6.1.4.1.99999.1.103": ("threshold_back","info",     "Metric returned to normal"),
    }

    try:
        from pysnmp.entity import engine as _trap_engine_mod, config as _trap_config
        from pysnmp.entity.rfc3413 import ntfrcv
        from pysnmp.carrier.asyncore.dgram import udp as _trap_udp
        TRAP_RECEIVER_AVAILABLE = True
    except ImportError:
        pass


class CollectorTrapReceiver:
    """
    Standalone SNMP trap receiver for collector agents.
    Received traps are handed to an upload_callback for forwarding
    to the central server via POST /collector/traps.

    Usage:
        receiver = CollectorTrapReceiver(
            upload_callback=lambda traps: uploader.queue_traps(traps),
            port=1620,
        )
        receiver.start()
    """

    def __init__(
        self,
        upload_callback: Callable[[list[dict]], None],
        port: int = SNMP_TRAP_PORT,
        community: str = "public",
        v3_user: Optional[str] = None,
        v3_auth_key: Optional[str] = None,
        v3_priv_key: Optional[str] = None,
        v3_auth_proto: str = "SHA",
        v3_priv_proto: str = "AES128",
        batch_size: int = 20,
        batch_interval_s: float = 10.0,
        ring_size: int = 200,
    ):
        self.upload_callback  = upload_callback
        self.port             = port
        self.community        = community
        self.v3_user          = v3_user or os.environ.get("TRAP_V3_USER", "srnagent")
        self.v3_auth_key      = v3_auth_key or os.environ.get("TRAP_V3_AUTH_KEY", "")
        self.v3_priv_key      = v3_priv_key or os.environ.get("TRAP_V3_PRIV_KEY", "")
        self.v3_auth_proto    = v3_auth_proto
        self.v3_priv_proto    = v3_priv_proto
        self.batch_size       = batch_size
        self.batch_interval_s = batch_interval_s
        self._ring            = deque(maxlen=ring_size)
        self._pending: list   = []
        self._last_flush      = time.time()
        self._running         = False
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if not TRAP_RECEIVER_AVAILABLE:
            log.warning("pysnmp not available — collector trap receiver disabled")
            return
        self._running = True
        self._thread  = threading.Thread(
            target=self._run_receiver,
            daemon=True,
            name="collector-trap-receiver",
        )
        self._thread.start()
        log.info("Collector trap receiver started on port %d", self.port)

    def stop(self) -> None:
        self._running = False

    def get_recent(self, limit: int = 50) -> list[dict]:
        return list(self._ring)[-limit:]

    def _handle_trap(self, snmpEngine, contextEngineId, contextName, varBinds, cbCtx):
        """pysnmp NotificationReceiver callback."""
        try:
            varBinds_list = list(varBinds) if varBinds else []
        except Exception:
            return

        # Extract source IP
        src_ip = "unknown"
        _TRAP_ADDR_OID = "1.3.6.1.6.3.18.1.3.0"
        for oid, val in varBinds_list:
            if _TRAP_ADDR_OID in str(oid.prettyPrint()):
                try:
                    import ipaddress as _ipa
                    _ipa.ip_address(str(val.prettyPrint()))
                    src_ip = str(val.prettyPrint())
                    break
                except Exception:
                    pass

        # Extract trap OID and varbind values
        trap_oid     = None
        varbind_vals = {}
        for oid, val in varBinds_list:
            oid_str = oid.prettyPrint()
            if oid_str in ("1.3.6.1.6.3.1.1.4.1.0", "1.3.6.1.6.3.1.1.4.1"):
                trap_oid = val.prettyPrint()
            else:
                try:
                    varbind_vals[oid_str] = int(val)
                except Exception:
                    varbind_vals[oid_str] = str(val)

        if not trap_oid:
            return

        info = _TRAP_OID_MAP.get(trap_oid)
        if not info:
            return

        alert_type, severity, base_msg = info

        trap_record = {
            "src_ip":       src_ip,
            "trap_oid":     trap_oid,
            "trap_type":    alert_type,
            "severity":     severity,
            "message":      base_msg,
            "varbinds":     varbind_vals,
            "received_at":  datetime.utcnow().isoformat(),
        }

        self._ring.append(trap_record)
        self._pending.append(trap_record)

        if len(self._pending) >= self.batch_size:
            self._flush()

    def _flush(self) -> None:
        if not self._pending:
            return
        batch = list(self._pending)
        self._pending.clear()
        self._last_flush = time.time()
        try:
            self.upload_callback(batch)
        except Exception as e:
            log.warning("Trap upload_callback failed: %s", e)

    def _run_receiver(self) -> None:
        try:
            snmpEng = _trap_engine_mod.SnmpEngine()

            # v2c
            _trap_config.addV1System(snmpEng, "trap-v2c", self.community)
            _trap_config.addVacmUser(snmpEng, 2, "trap-v2c", "noAuthNoPriv", (1,3,6), (1,3,6))

            # v3 (if credentials provided)
            if self.v3_auth_key:
                _USM_SHA1   = (1,3,6,1,6,3,10,1,1,3)
                _USM_AES128 = (1,3,6,1,6,3,10,1,2,4)
                _trap_config.addV3User(
                    snmpEng,
                    self.v3_user,
                    _USM_SHA1, self.v3_auth_key,
                    _USM_AES128, self.v3_priv_key or self.v3_auth_key,
                )
                _trap_config.addVacmUser(snmpEng, 3, self.v3_user, "authPriv", (1,3,6), (1,3,6))

            _trap_config.addTransport(
                snmpEng,
                _trap_udp.domainName,
                _trap_udp.UdpTransport().openServerMode(("0.0.0.0", self.port)),
            )
            ntfrcv.NotificationReceiver(snmpEng, self._handle_trap)
            snmpEng.transportDispatcher.jobStarted(1)
            log.info("Collector trap receiver listening on port %d", self.port)

            # Run dispatcher in a loop so we can check _running
            while self._running:
                try:
                    snmpEng.transportDispatcher.runDispatcher(1)
                except Exception:
                    pass
                now = time.time()
                if self._pending and now - self._last_flush >= self.batch_interval_s:
                    self._flush()

            snmpEng.transportDispatcher.closeDispatcher()
        except Exception as e:
            log.error("Collector trap receiver error: %s", e)
