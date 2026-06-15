"""
shared/syslog.py — Sri Ranga Net Mapper Shared Syslog Logic
============================================================
Thin facade over the central appconf.syslog module.
Collector agents import THIS module; the central server imports appconf.syslog.

In COLLECTOR mode the syslog listener is started standalone and events
are forwarded to the central server via HTTP POST /collector/syslog
instead of being written to PostgreSQL directly.
"""

from __future__ import annotations
import json
import logging
import os
import socket
import ipaddress
import time
from collections import deque
from datetime import datetime, timezone
from typing import Callable, Optional

log = logging.getLogger("srn.shared.syslog")

# ── Try central mode ───────────────────────────────────────────────────
try:
    from appconf.syslog import (
        parse_syslog_message,
        SEVERITY_NAMES,
        FACILITY_NAMES,
        SYSLOG_PORT,
    )
    _CENTRAL_MODE = True
except ImportError:
    _CENTRAL_MODE = False

    # ── Standalone parser (mirrors appconf/syslog.py) ─────────────────
    import re

    SYSLOG_PORT   = int(os.environ.get("SYSLOG_PORT", 5514))
    SYSLOG_BIND   = os.environ.get("SYSLOG_BIND", "0.0.0.0")

    SEVERITY_NAMES = {
        0: "emergency", 1: "alert",  2: "critical", 3: "error",
        4: "warning",   5: "notice", 6: "info",      7: "debug",
    }
    FACILITY_NAMES = {
        0: "kernel", 1: "user", 2: "mail", 3: "daemon",
        4: "auth",   5: "syslog", 16: "local0", 23: "local7",
    }

    _RFC5424_RE = re.compile(
        r"^<(?P<pri>\d{1,3})>(?P<version>\d+) (?P<timestamp>\S+) "
        r"(?P<hostname>\S+) (?P<appname>\S+) (?P<procid>\S+) (?P<msgid>\S+) "
        r"(?P<structured_data>\S+|\[.*?\]+) (?P<message>.*)",
        re.DOTALL,
    )
    _RFC3164_RE = re.compile(
        r"^<(?P<pri>\d{1,3})>(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"(?P<hostname>\S+)\s+(?P<program>[^\[:]+)?(?:\[(?P<pid>\d+)\])?(?::\s*)?(?P<message>.*)",
        re.DOTALL,
    )

    def _parse_priority(pri_str: str) -> tuple[int, int]:
        try:
            pri = int(pri_str)
            return divmod(pri, 8)
        except (ValueError, TypeError):
            return 1, 6

    def parse_syslog_message(raw: str, source_ip: str) -> dict:
        if raw.startswith("<"):
            m5 = _RFC5424_RE.match(raw)
            if m5:
                fac, sev = _parse_priority(m5.group("pri"))
                hostname = m5.group("hostname")
                if hostname == "-":
                    hostname = source_ip
                return {
                    "timestamp":  datetime.now(timezone.utc),
                    "source_ip":  source_ip,
                    "hostname":   hostname,
                    "facility":   fac,
                    "severity":   sev,
                    "program":    m5.group("appname") if m5.group("appname") != "-" else None,
                    "message":    (m5.group("message") or "").strip(),
                    "raw_message": raw[:8192],
                    "format":     "rfc5424",
                }
            m3 = _RFC3164_RE.match(raw)
            if m3:
                fac, sev = _parse_priority(m3.group("pri"))
                return {
                    "timestamp":  datetime.now(timezone.utc),
                    "source_ip":  source_ip,
                    "hostname":   m3.group("hostname") or source_ip,
                    "facility":   fac,
                    "severity":   sev,
                    "program":    (m3.group("program") or "").strip() or None,
                    "message":    (m3.group("message") or "").strip(),
                    "raw_message": raw[:8192],
                    "format":     "rfc3164",
                }
        return {
            "timestamp":  datetime.now(timezone.utc),
            "source_ip":  source_ip,
            "hostname":   source_ip,
            "facility":   1,
            "severity":   6,
            "program":    None,
            "message":    raw[:8192].strip(),
            "raw_message": raw[:8192],
            "format":     "plain",
        }


def _serialise_event(event: dict) -> dict:
    """Make event JSON-serialisable."""
    out = {}
    for k, v in event.items():
        if isinstance(v, datetime):
            out[k] = v.isoformat()
        else:
            out[k] = v
    return out


# ═══════════════════════════════════════════════════════════════
#  COLLECTOR-MODE SYSLOG LISTENER
# ═══════════════════════════════════════════════════════════════

class CollectorSyslogListener:
    """
    Standalone UDP syslog listener for collector agents.
    Parsed events are handed to an upload_callback instead of PostgreSQL.

    Usage:
        listener = CollectorSyslogListener(
            upload_callback=lambda events: uploader.queue_syslog(events),
            port=5514,
        )
        listener.start()   # runs in a background thread
    """

    def __init__(
        self,
        upload_callback: Callable[[list[dict]], None],
        port: int = SYSLOG_PORT,
        bind: str = "0.0.0.0",
        batch_size: int = 50,
        batch_interval_s: float = 5.0,
        ring_size: int = 500,
    ):
        self.upload_callback   = upload_callback
        self.port              = port
        self.bind              = bind
        self.batch_size        = batch_size
        self.batch_interval_s  = batch_interval_s
        self._ring             = deque(maxlen=ring_size)
        self._pending: list    = []
        self._last_flush       = time.time()
        self._running          = False
        self._thread           = None

    def start(self) -> None:
        import threading
        self._running = True
        self._thread = threading.Thread(
            target=self._listener_loop,
            daemon=True,
            name="collector-syslog-listener",
        )
        self._thread.start()
        log.info("Collector syslog listener started on %s:%d", self.bind, self.port)

    def stop(self) -> None:
        self._running = False

    def get_recent(self, limit: int = 100) -> list[dict]:
        return list(self._ring)[-limit:]

    def _listener_loop(self) -> None:
        consecutive_errors = 0
        while self._running:
            sock = None
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.settimeout(1.0)
                sock.bind((self.bind, self.port))
                consecutive_errors = 0

                while self._running:
                    try:
                        data, addr = sock.recvfrom(65535)
                        source_ip  = addr[0]
                        try:
                            ipaddress.ip_address(source_ip)
                        except ValueError:
                            continue
                        try:
                            raw = data.decode("utf-8", errors="replace")
                        except Exception:
                            continue

                        event = parse_syslog_message(raw, source_ip)
                        serialised = _serialise_event(event)
                        self._ring.append(serialised)
                        self._pending.append(serialised)

                        now = time.time()
                        if (
                            len(self._pending) >= self.batch_size
                            or now - self._last_flush >= self.batch_interval_s
                        ):
                            self._flush()

                    except socket.timeout:
                        # Also flush on idle
                        now = time.time()
                        if self._pending and now - self._last_flush >= self.batch_interval_s:
                            self._flush()
                        continue
                    except OSError as e:
                        log.warning("Syslog recv error: %s", e)
                        break

            except OSError as e:
                consecutive_errors += 1
                log.error("Syslog bind error (attempt %d): %s", consecutive_errors, e)
                if consecutive_errors >= 10:
                    log.error("Syslog listener giving up after %d errors", consecutive_errors)
                    break
                time.sleep(min(2 ** consecutive_errors, 30))
            finally:
                if sock:
                    try:
                        sock.close()
                    except Exception:
                        pass

    def _flush(self) -> None:
        if not self._pending:
            return
        batch = list(self._pending)
        self._pending.clear()
        self._last_flush = time.time()
        try:
            self.upload_callback(batch)
        except Exception as e:
            log.warning("Syslog upload_callback failed: %s", e)
