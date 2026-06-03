"""Event collector: receives honeypot events, stores in SQLite, publishes to Redis."""

import json
import logging
from pathlib import Path
from typing import Optional

import aiosqlite

from .config import settings
from .models import AttackEvent, init_db
from .redis_bridge import RedisBridge

logger = logging.getLogger(__name__)


class EventCollector:
    """Collects attack events from honeypots and persists them."""

    def __init__(self, redis_bridge: Optional[RedisBridge] = None):
        self._db: Optional[aiosqlite.Connection] = None
        self._redis = redis_bridge

    async def connect(self) -> None:
        """Initialize database connection."""
        db_path = settings.db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)

        # Run sync init to create tables
        init_db(db_path)

        self._db = await aiosqlite.connect(db_path)
        self._db.row_factory = aiosqlite.Row
        logger.info("EventCollector connected to %s", db_path)

    async def disconnect(self) -> None:
        """Close database connection."""
        if self._db:
            await self._db.close()
            logger.info("EventCollector disconnected")

    async def add_event(self, event: AttackEvent) -> int:
        """Store an attack event and publish to Redis. Returns the event ID."""
        cursor = await self._db.execute(
            """INSERT INTO attacks (timestamp, attacker_ip, attacker_port, protocol,
               honeypot_port, action, payload, session_id, raw_data, country, city)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                event.timestamp, event.attacker_ip, event.attacker_port,
                event.protocol, event.honeypot_port, event.action,
                event.payload, event.session_id, event.raw_data,
                event.country, event.city,
            ),
        )
        await self._db.commit()
        event_id = cursor.lastrowid

        # Build event dict for Redis broadcast
        event_dict = {
            "id": event_id,
            "timestamp": event.timestamp,
            "attacker_ip": event.attacker_ip,
            "attacker_port": event.attacker_port,
            "protocol": event.protocol,
            "honeypot_port": event.honeypot_port,
            "action": event.action,
            "payload": event.payload[:500],  # Truncate for real-time display
            "session_id": event.session_id,
            "country": event.country,
            "city": event.city,
        }

        if self._redis:
            await self._redis.publish_event(event_dict)

        logger.debug("Event #%d: %s:%d -> %s/%s:%d",
                      event_id, event.attacker_ip, event.attacker_port,
                      event.protocol, event.action, event.honeypot_port)
        return event_id

    async def upsert_session(self, attacker_ip: str, protocol: str, timestamp: str) -> None:
        """Update or create an attacker session."""
        existing = await self._db.execute(
            "SELECT id, total_events FROM sessions WHERE attacker_ip = ? AND protocol = ?",
            (attacker_ip, protocol),
        )
        row = await existing.fetchone()
        if row:
            await self._db.execute(
                "UPDATE sessions SET last_seen = ?, total_events = total_events + 1 WHERE id = ?",
                (timestamp, row["id"]),
            )
        else:
            await self._db.execute(
                "INSERT INTO sessions (attacker_ip, first_seen, last_seen, protocol, total_events) "
                "VALUES (?, ?, ?, ?, 1)",
                (attacker_ip, timestamp, timestamp, protocol),
            )
        await self._db.commit()

    async def get_attacks(
        self, limit: int = 100, offset: int = 0,
        protocol: Optional[str] = None, attacker_ip: Optional[str] = None,
    ) -> list[dict]:
        """Query attacks with optional filters."""
        query = "SELECT * FROM attacks WHERE 1=1"
        params: list = []
        if protocol:
            query += " AND protocol = ?"
            params.append(protocol)
        if attacker_ip:
            query += " AND attacker_ip = ?"
            params.append(attacker_ip)
        query += " ORDER BY id DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        cursor = await self._db.execute(query, params)
        rows = await cursor.fetchall()
        return [dict(row) for row in rows]

    async def get_stats(self) -> dict:
        """Get aggregate attack statistics."""
        total = await self._db.execute("SELECT COUNT(*) as cnt FROM attacks")
        total_count = (await total.fetchone())["cnt"]

        by_protocol = await self._db.execute(
            "SELECT protocol, COUNT(*) as cnt FROM attacks GROUP BY protocol"
        )
        protocol_stats = {row["protocol"]: row["cnt"] for row in await by_protocol.fetchall()}

        top_ips = await self._db.execute(
            "SELECT attacker_ip, COUNT(*) as cnt FROM attacks "
            "GROUP BY attacker_ip ORDER BY cnt DESC LIMIT 10"
        )
        top_attackers = [{"ip": row["attacker_ip"], "count": row["cnt"]}
                         for row in await top_ips.fetchall()]

        return {
            "total_attacks": total_count,
            "by_protocol": protocol_stats,
            "top_attackers": top_attackers,
        }
