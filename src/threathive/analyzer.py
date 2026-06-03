"""Attack pattern analyzer — classifies attacks by behavior patterns."""

import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Optional

logger = logging.getLogger(__name__)


class AttackCategory(str, Enum):
    SCAN = "scan"                 # Port/directory scanning
    BRUTE_FORCE = "brute_force"   # Credential guessing
    EXPLOIT = "exploit"           # Vulnerability exploitation
    RECON = "recon"              # Information gathering
    DATA_EXFIL = "data_exfil"     # Data theft attempt
    C2 = "c2"                    # Command & control
    UNKNOWN = "unknown"


EXPLOIT_PATTERNS = [
    # Log4Shell
    (r'\$\{jndi:', AttackCategory.EXPLOIT),
    (r'\$\{lower:', AttackCategory.EXPLOIT),
    # SQL injection
    (r"(?i)(union\s+select|or\s+1=1|' OR '1'='1)", AttackCategory.EXPLOIT),
    # Path traversal
    (r'\.\./\.\./', AttackCategory.EXPLOIT),
    (r'\.\.\\\.\.\\', AttackCategory.EXPLOIT),
    # Command injection
    (r'[;&|`]\s*(id|whoami|uname|cat\s+/etc)', AttackCategory.EXPLOIT),
    (r'\$\(', AttackCategory.EXPLOIT),
    # SSTI
    (r'\{\{.*\}\}', AttackCategory.EXPLOIT),
    (r'\{%', AttackCategory.EXPLOIT),
    # XXE
    (r'<!ENTITY', AttackCategory.EXPLOIT),
    # PHP object injection
    (r'O:\d+:"', AttackCategory.EXPLOIT),
]


@dataclass
class AnalysisResult:
    """Result of analyzing a single attack event."""
    category: AttackCategory = AttackCategory.UNKNOWN
    tags: list[str] = field(default_factory=list)
    confidence: float = 0.0  # 0.0-1.0
    details: str = ""


class AttackAnalyzer:
    """Analyzes attack events to classify and tag them."""

    def classify(self, event: dict) -> AnalysisResult:
        """Classify a single attack event."""
        result = AnalysisResult()
        protocol = event.get("protocol", "")
        action = event.get("action", "")
        payload = event.get("payload", "")

        # 1. Protocol + action heuristics
        if protocol == "ssh":
            if "login_attempt" in action:
                result = AnalysisResult(
                    category=AttackCategory.BRUTE_FORCE,
                    tags=["ssh", "credential_attempt"],
                    confidence=0.8,
                    details="SSH login attempt"
                )
            elif "exec" in action:
                result = AnalysisResult(
                    category=AttackCategory.EXPLOIT,
                    tags=["ssh", "command_execution"],
                    confidence=0.7,
                    details=f"SSH exec: {action}"
                )

        elif protocol == "http":
            if any(p in action for p in ["/wp-login", "/admin", "/login"]):
                result = AnalysisResult(
                    category=AttackCategory.RECON,
                    tags=["http", "admin_discovery"],
                    confidence=0.6,
                    details=f"Admin page probe: {action}"
                )
            elif any(p in action for p in ["/.env", "/.git", "/config", "/backup"]):
                result = AnalysisResult(
                    category=AttackCategory.RECON,
                    tags=["http", "sensitive_file"],
                    confidence=0.8,
                    details=f"Sensitive file probe: {action}"
                )
            elif "/phpmyadmin" in action or "/phpinfo" in action:
                result = AnalysisResult(
                    category=AttackCategory.RECON,
                    tags=["http", "tech_recon"],
                    confidence=0.7,
                    details=f"Tech stack probe: {action}"
                )

        elif protocol == "mysql":
            if "login_attempt" in action:
                result = AnalysisResult(
                    category=AttackCategory.BRUTE_FORCE,
                    tags=["mysql", "credential_attempt"],
                    confidence=0.8,
                    details="MySQL login attempt"
                )
            elif "query" in action:
                result = AnalysisResult(
                    category=AttackCategory.DATA_EXFIL,
                    tags=["mysql", "query"],
                    confidence=0.5,
                    details=f"MySQL query: {payload[:100]}"
                )

        elif protocol == "redis":
            if "set" in action.lower() and "ssh" in payload.lower():
                result = AnalysisResult(
                    category=AttackCategory.EXPLOIT,
                    tags=["redis", "ssh_key_injection"],
                    confidence=0.95,
                    details="Redis SSH key injection attack"
                )
            elif "config" in action.lower():
                result = AnalysisResult(
                    category=AttackCategory.EXPLOIT,
                    tags=["redis", "config_abuse"],
                    confidence=0.7,
                    details="Redis CONFIG abuse"
                )
            elif "slaveof" in action.lower() or "replicaof" in action.lower():
                result = AnalysisResult(
                    category=AttackCategory.EXPLOIT,
                    tags=["redis", "replication_abuse"],
                    confidence=0.8,
                    details="Redis replication attack"
                )

        # 2. Payload pattern matching
        for pattern, cat in EXPLOIT_PATTERNS:
            if re.search(pattern, payload):
                result = AnalysisResult(
                    category=cat,
                    tags=result.tags + ["exploit_pattern"],
                    confidence=max(result.confidence, 0.85),
                    details=f"Exploit pattern matched: {pattern}"
                )
                break

        return result

    def detect_scanning(self, events: list[dict], window_seconds: int = 60, threshold: int = 10) -> list[str]:
        """Detect IPs that are scanning (many events in a short window)."""
        ip_counts: dict[str, list[datetime]] = defaultdict(list)
        now = datetime.now(timezone.utc)

        for e in events:
            ip = e.get("attacker_ip", "")
            ts_str = e.get("timestamp", "")
            try:
                ts = datetime.fromisoformat(ts_str)
            except (ValueError, TypeError):
                continue
            if (now - ts).total_seconds() < window_seconds:
                ip_counts[ip].append(ts)

        scanners = []
        for ip, timestamps in ip_counts.items():
            if len(timestamps) >= threshold:
                scanners.append(ip)

        return scanners

    def detect_brute_force(self, events: list[dict], window_seconds: int = 300, threshold: int = 5) -> list[dict]:
        """Detect brute force attacks (many login attempts)."""
        from collections import defaultdict
        login_events: dict[str, list[dict]] = defaultdict(list)
        now = datetime.now(timezone.utc)

        for e in events:
            if "login" in e.get("action", "").lower():
                ip = e.get("attacker_ip", "")
                ts_str = e.get("timestamp", "")
                try:
                    ts = datetime.fromisoformat(ts_str)
                except (ValueError, TypeError):
                    continue
                if (now - ts).total_seconds() < window_seconds:
                    login_events[ip].append(e)

        results = []
        for ip, evts in login_events.items():
            if len(evts) >= threshold:
                results.append({
                    "ip": ip,
                    "count": len(evts),
                    "protocol": evts[0].get("protocol", ""),
                    "window_seconds": window_seconds,
                })

        return results
