"""Attacker profiler — aggregates behavior by IP to build attacker profiles."""

import logging
from collections import defaultdict
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger(__name__)


class AttackerProfile:
    """Aggregated profile of an attacker IP."""

    def __init__(self, ip: str):
        self.ip = ip
        self.total_attacks: int = 0
        self.first_seen: Optional[str] = None
        self.last_seen: Optional[str] = None
        self.protocols: set[str] = set()
        self.actions: set[str] = set()
        self.ports_targeted: set[int] = set()
        self.payloads: list[str] = []      # Last 20 unique payloads
        self.session_ids: set[str] = set()
        self.timeline: list[dict] = []     # Chronological attack timeline
        self.reputation_score: float = 0.0
        self.country: str = ""
        self.isp: str = ""

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "total_attacks": self.total_attacks,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "protocols": sorted(self.protocols),
            "actions": sorted(self.actions),
            "ports_targeted": sorted(self.ports_targeted),
            "unique_sessions": len(self.session_ids),
            "recent_payloads": self.payloads[-10:],
            "timeline": self.timeline[-30:],
            "reputation_score": self.reputation_score,
            "country": self.country,
            "isp": self.isp,
            "risk_level": ("critical" if self.reputation_score >= 80 else
                          "high" if self.reputation_score >= 60 else
                          "medium" if self.reputation_score >= 30 else "low"),
        }


class AttackerProfiler:
    """Builds attacker profiles from event data."""

    def __init__(self):
        pass

    def build_profile(self, events: list[dict], reputation: float = 0.0,
                      country: str = "", isp: str = "") -> AttackerProfile:
        """Build a profile from a list of events for a single IP."""
        if not events:
            return AttackerProfile("unknown")

        ip = events[0].get("attacker_ip", "unknown")
        profile = AttackerProfile(ip)
        profile.total_attacks = len(events)
        profile.reputation_score = reputation
        profile.country = country
        profile.isp = isp

        seen_payloads = set()
        for e in sorted(events, key=lambda x: x.get("timestamp", "")):
            ts = e.get("timestamp", "")
            if not profile.first_seen or ts < profile.first_seen:
                profile.first_seen = ts
            if not profile.last_seen or ts > profile.last_seen:
                profile.last_seen = ts

            proto = e.get("protocol", "")
            if proto:
                profile.protocols.add(proto)

            action = e.get("action", "")
            if action:
                profile.actions.add(action)

            port = e.get("honeypot_port", 0)
            if port:
                profile.ports_targeted.add(port)

            sid = e.get("session_id", "")
            if sid:
                profile.session_ids.add(sid)

            payload = e.get("payload", "")
            if payload and payload not in seen_payloads:
                seen_payloads.add(payload)
                profile.payloads.append(payload)

            profile.timeline.append({
                "timestamp": ts,
                "protocol": proto,
                "action": action,
                "payload": payload[:200],
            })

        return profile

    def build_all(self, events: list[dict]) -> dict[str, AttackerProfile]:
        """Build profiles grouped by attacker IP."""
        by_ip: dict[str, list[dict]] = defaultdict(list)
        for e in events:
            by_ip[e.get("attacker_ip", "unknown")].append(e)

        return {ip: self.build_profile(evts) for ip, evts in by_ip.items()}
