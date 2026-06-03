"""Threat intelligence engine — AbuseIPDB integration + reputation scoring."""

import asyncio
import logging
from datetime import datetime, timezone
from typing import Optional

import aiohttp

from .config import settings
from .redis_bridge import RedisBridge

logger = logging.getLogger(__name__)

ABUSEIPDB_API = "https://api.abuseipdb.com/api/v2/check"
CACHE_TTL = 86400  # 24 hours
CACHE_PREFIX = "intel:ip:"


class IntelResult:
    """Threat intelligence lookup result."""

    def __init__(self, ip: str, data: dict):
        self.ip = ip
        self.abuse_score: int = data.get("abuseConfidenceScore", 0)
        self.total_reports: int = data.get("totalReports", 0)
        self.country: str = data.get("countryName", "")
        self.isp: str = data.get("isp", "")
        self.domain: str = data.get("domain", "")
        self.last_reported: str = data.get("lastReportedAt", "")
        self.usage_type: str = data.get("usageType", "")
        self.is_public: bool = data.get("isPublic", False)
        self.is_whitelisted: bool = data.get("isWhitelisted", False)


class IntelEngine:
    """Threat intelligence engine with AbuseIPDB integration and local caching."""

    def __init__(self, redis: RedisBridge | None = None):
        self._redis = redis
        self._session: Optional[aiohttp.ClientSession] = None

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None:
            self._session = aiohttp.ClientSession()
        return self._session

    async def lookup(self, ip: str) -> Optional[IntelResult]:
        """Look up an IP in AbuseIPDB, with Redis cache."""
        # Skip private/local IPs
        if ip.startswith(("127.", "10.", "192.168.", "172.16.", "172.17.",
                          "172.18.", "172.19.", "172.20.", "172.21.",
                          "172.22.", "172.23.", "172.24.", "172.25.",
                          "172.26.", "172.27.", "172.28.", "172.29.",
                          "172.30.", "172.31.")):
            return None

        # Check cache
        if self._redis:
            cache_key = f"{CACHE_PREFIX}{ip}"
            cached = await self._redis.cache_get(cache_key)
            if cached:
                import json
                data = json.loads(cached)
                return IntelResult(ip, {"data": data} if "abuseConfidenceScore" not in data else data)

        # Query AbuseIPDB
        if not settings.abuseipdb_api_key:
            logger.debug("No AbuseIPDB API key configured")
            return None

        try:
            session = await self._get_session()
            headers = {
                "Key": settings.abuseipdb_api_key,
                "Accept": "application/json",
            }
            params = {
                "ipAddress": ip,
                "maxAgeInDays": 90,
                "verbose": "",
            }
            async with session.get(ABUSEIPDB_API, headers=headers, params=params, timeout=10) as resp:
                if resp.status == 200:
                    body = await resp.json()
                    data = body.get("data", {})
                    result = IntelResult(ip, {"data": data} if "abuseConfidenceScore" not in data else data)

                    # Cache result
                    if self._redis:
                        import json
                        await self._redis.cache_set(
                            f"{CACHE_PREFIX}{ip}",
                            json.dumps(data),
                            CACHE_TTL,
                        )
                    return result
                elif resp.status == 429:
                    logger.warning("AbuseIPDB rate limited")
                else:
                    logger.debug("AbuseIPDB returned %d for %s", resp.status, ip)
        except Exception as e:
            logger.debug("AbuseIPDB lookup failed for %s: %s", ip, e)

        return None

    async def compute_reputation(self, ip: str, event_count: int = 0,
                                  event_types: list[str] | None = None) -> dict:
        """Compute a reputation score (0-100) for an IP.
        
        Score components:
        - AbuseIPDB score (0-60 points)
        - Local event frequency (0-20 points)
        - Attack severity (0-20 points)
        """
        score = 0
        components = {}

        # AbuseIPDB component (0-60)
        intel = await self.lookup(ip)
        if intel:
            abuse_component = min(intel.abuse_score * 0.6, 60)
            score += abuse_component
            components["abuseipdb"] = {
                "score": intel.abuse_score,
                "contribution": abuse_component,
                "reports": intel.total_reports,
                "country": intel.country,
                "isp": intel.isp,
            }

        # Frequency component (0-20)
        if event_count > 0:
            freq_component = min(event_count * 2, 20)
            score += freq_component
            components["frequency"] = {
                "count": event_count,
                "contribution": freq_component,
            }

        # Severity component (0-20)
        if event_types:
            severe_actions = {"exploit", "brute_force", "data_exfil", "c2",
                              "ssh_key_injection", "config_abuse"}
            severe_count = sum(1 for t in event_types if t in severe_actions)
            severity_component = min(severe_count * 5, 20)
            score += severity_component
            components["severity"] = {
                "severe_actions": severe_count,
                "types": event_types,
                "contribution": severity_component,
            }

        return {
            "ip": ip,
            "reputation_score": round(min(score, 100), 1),
            "components": components,
            "level": "critical" if score >= 80 else "high" if score >= 60 else
                     "medium" if score >= 30 else "low",
        }

    async def close(self):
        if self._session:
            await self._session.close()
            self._session = None
