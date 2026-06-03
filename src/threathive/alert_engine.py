"""Alert engine — generates security alerts based on attack patterns and thresholds."""

import logging
from collections import defaultdict
from datetime import datetime, timezone
from typing import Optional

from .config import settings
from .models import Alert, Severity
from .collector import EventCollector

logger = logging.getLogger(__name__)


class AlertEngine:
    """Generates alerts based on configurable rules."""

    def __init__(self, collector: EventCollector):
        self._collector = collector
        self._recent_alerts: dict[str, datetime] = {}  # dedup key -> last alert time

    async def evaluate(self, events: list[dict]) -> list[Alert]:
        """Evaluate all alert rules against recent events."""
        alerts = []

        alerts.extend(await self._check_high_frequency(events))
        alerts.extend(await self._check_brute_force(events))
        alerts.extend(await self._check_critical_exploit(events))
        alerts.extend(await self._check_multi_protocol(events))

        # Deduplicate and persist
        new_alerts = []
        for alert in alerts:
            dedup_key = f"{alert.rule_name}:{alert.attacker_ip}"
            last = self._recent_alerts.get(dedup_key)
            now = datetime.now(timezone.utc)
            if last and (now - last).total_seconds() < 3600:  # dedup 1 hour
                continue
            self._recent_alerts[dedup_key] = now
            new_alerts.append(alert)

            # Persist to database
            cursor = await self._collector._db.execute(
                """INSERT INTO alerts (timestamp, rule_name, severity, attacker_ip, description)
                   VALUES (?, ?, ?, ?, ?)""",
                (alert.timestamp, alert.rule_name, alert.severity.value,
                 alert.attacker_ip, alert.description),
            )
            await self._collector._db.commit()

        return new_alerts

    async def _check_high_frequency(self, events: list[dict]) -> list[Alert]:
        """Alert when an IP generates too many events in the alert window."""
        ip_counts: dict[str, list[str]] = defaultdict(list)
        now = datetime.now(timezone.utc)

        for e in events:
            ip = e.get("attacker_ip", "")
            ts_str = e.get("timestamp", "")
            try:
                ts = datetime.fromisoformat(ts_str)
            except (ValueError, TypeError):
                continue
            if (now - ts).total_seconds() < settings.alert_window_seconds:
                ip_counts[ip].append(ts_str)

        alerts = []
        for ip, timestamps in ip_counts.items():
            if len(timestamps) >= settings.alert_threshold_login_attempts:
                alerts.append(Alert(
                    rule_name="high_frequency",
                    severity=Severity.HIGH,
                    attacker_ip=ip,
                    description=(f"IP {ip} generated {len(timestamps)} events "
                                 f"in {settings.alert_window_seconds}s"),
                ))
        return alerts

    async def _check_brute_force(self, events: list[dict]) -> list[Alert]:
        """Alert on brute force patterns (many login attempts)."""
        ip_logins: dict[str, int] = defaultdict(int)
        now = datetime.now(timezone.utc)

        for e in events:
            action = e.get("action", "")
            if "login" not in action.lower():
                continue
            ip = e.get("attacker_ip", "")
            ts_str = e.get("timestamp", "")
            try:
                ts = datetime.fromisoformat(ts_str)
            except (ValueError, TypeError):
                continue
            if (now - ts).total_seconds() < 600:  # 10 minutes
                ip_logins[ip] += 1

        alerts = []
        for ip, count in ip_logins.items():
            if count >= 5:
                alerts.append(Alert(
                    rule_name="brute_force",
                    severity=Severity.CRITICAL,
                    attacker_ip=ip,
                    description=f"Brute force: {count} login attempts from {ip} in 10 minutes",
                ))
        return alerts

    async def _check_critical_exploit(self, events: list[dict]) -> list[Alert]:
        """Alert on known critical exploit patterns."""
        critical_patterns = ["jndi:", "ssh_key", "config set", "/etc/passwd",
                             "union select", "wget http", "curl http"]
        alerts = []

        for e in events:
            payload = e.get("payload", "").lower()
            for pattern in critical_patterns:
                if pattern in payload:
                    alerts.append(Alert(
                        rule_name="critical_exploit",
                        severity=Severity.CRITICAL,
                        attacker_ip=e.get("attacker_ip", ""),
                        description=f"Critical exploit pattern '{pattern}' from "
                                     f"{e.get('attacker_ip')} on {e.get('protocol')}",
                    ))
                    break
        return alerts

    async def _check_multi_protocol(self, events: list[dict]) -> list[Alert]:
        """Alert when an IP attacks multiple protocols."""
        ip_protocols: dict[str, set[str]] = defaultdict(set)
        now = datetime.now(timezone.utc)

        for e in events:
            ip = e.get("attacker_ip", "")
            protocol = e.get("protocol", "")
            ts_str = e.get("timestamp", "")
            try:
                ts = datetime.fromisoformat(ts_str)
            except (ValueError, TypeError):
                continue
            if (now - ts).total_seconds() < 3600:
                ip_protocols[ip].add(protocol)

        alerts = []
        for ip, protocols in ip_protocols.items():
            if len(protocols) >= 3:
                alerts.append(Alert(
                    rule_name="multi_protocol_attack",
                    severity=Severity.HIGH,
                    attacker_ip=ip,
                    description=f"Multi-protocol attack: {ip} targeting "
                                 f"{', '.join(sorted(protocols))} ({len(protocols)} protocols)",
                ))
        return alerts

    async def get_recent(self, limit: int = 50) -> list[dict]:
        """Get recent alerts from database."""
        cursor = await self._collector._db.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)
        )
        rows = await cursor.fetchall()
        return [dict(row) for row in rows]
