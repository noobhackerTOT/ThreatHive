"""IOC (Indicator of Compromise) extractor from attack payloads."""

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class IOCs:
    """Extracted indicators of compromise."""
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    hashes: dict[str, list[str]] = field(default_factory=dict)  # md5/sha1/sha256 -> [...]
    emails: list[str] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)
    filenames: list[str] = field(default_factory=list)

    @property
    def all_ips(self) -> list[str]:
        return self.ipv4 + self.ipv6

    @property
    def total(self) -> int:
        return (len(self.ipv4) + len(self.ipv6) + len(self.domains) +
                len(self.urls) + sum(len(v) for v in self.hashes.values()) +
                len(self.emails) + len(self.cves) + len(self.filenames))


# Regex patterns for IOC extraction
IPV4_PATTERN = re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b')
IPV6_PATTERN = re.compile(r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b')
DOMAIN_PATTERN = re.compile(r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b')
URL_PATTERN = re.compile(r'https?://[^\s<>"\'|]+')
MD5_PATTERN = re.compile(r'\b[a-fA-F0-9]{32}\b')
SHA1_PATTERN = re.compile(r'\b[a-fA-F0-9]{40}\b')
SHA256_PATTERN = re.compile(r'\b[a-fA-F0-9]{64}\b')
EMAIL_PATTERN = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b')
CVE_PATTERN = re.compile(r'CVE-\d{4}-\d{4,7}', re.IGNORECASE)

# Common false-positive domains (internal, test, etc.)
SKIP_DOMAINS = {
    "localhost", "example.com", "test.com", "internal", ".local",
    "0.0.0.0", "127.0.0.1", "apache.org", "nginx.org",
    "w3.org", "schema.org", "wordpress.org",
}


class IOCExtractor:
    """Extract IOCs from attack payloads and raw data."""

    def extract(self, payload: str, raw_data: Optional[dict] = None) -> IOCs:
        """Extract all IOCs from a payload string."""
        iocs = IOCs()

        if not payload:
            return iocs

        # IPv4
        for match in IPV4_PATTERN.finditer(payload):
            ip = match.group()
            try:
                addr = ipaddress.ip_address(ip)
                if not addr.is_private and not addr.is_loopback and not addr.is_link_local:
                    if ip not in iocs.ipv4:
                        iocs.ipv4.append(ip)
            except ValueError:
                pass

        # IPv6
        for match in IPV6_PATTERN.finditer(payload):
            ip = match.group()
            if ip not in iocs.ipv6:
                iocs.ipv6.append(ip)

        # URLs
        for match in URL_PATTERN.finditer(payload):
            url = match.group().rstrip('.,;:)')
            if url not in iocs.urls:
                iocs.urls.append(url)

        # Domains
        for match in DOMAIN_PATTERN.finditer(payload):
            domain = match.group().lower().rstrip('.')
            if domain not in SKIP_DOMAINS and not any(domain.endswith('.' + d) for d in SKIP_DOMAINS):
                # Not already captured as a URL
                is_in_url = any(domain in url for url in iocs.urls)
                if not is_in_url and domain not in iocs.domains:
                    iocs.domains.append(domain)

        # Hashes
        for match in MD5_PATTERN.finditer(payload):
            iocs.hashes.setdefault("md5", []).append(match.group())
        for match in SHA256_PATTERN.finditer(payload):
            iocs.hashes.setdefault("sha256", []).append(match.group())
        for match in SHA1_PATTERN.finditer(payload):
            h = match.group()
            # Avoid dup with SHA256 matches
            if h not in iocs.hashes.get("sha256", []):
                iocs.hashes.setdefault("sha1", []).append(h)

        # Emails
        for match in EMAIL_PATTERN.finditer(payload):
            email = match.group()
            if email not in iocs.emails:
                iocs.emails.append(email)

        # CVEs
        for match in CVE_PATTERN.finditer(payload):
            cve = match.group().upper()
            if cve not in iocs.cves:
                iocs.cves.append(cve)

        return iocs

    def extract_all(self, events: list[dict]) -> dict[str, IOCs]:
        """Extract IOCs from multiple events, grouped by attacker IP."""
        by_ip: dict[str, IOCs] = {}
        for event in events:
            ip = event.get("attacker_ip", "")
            if ip not in by_ip:
                by_ip[ip] = IOCs()
            raw = event.get("raw_data", "")
            if isinstance(raw, str):
                import json
                try:
                    raw = json.loads(raw)
                except json.JSONDecodeError:
                    raw = None
            iocs = self.extract(event.get("payload", ""), raw)
            # Merge
            by_ip[ip].ipv4.extend(i for i in iocs.ipv4 if i not in by_ip[ip].ipv4)
            by_ip[ip].domains.extend(d for d in iocs.domains if d not in by_ip[ip].domains)
            by_ip[ip].urls.extend(u for u in iocs.urls if u not in by_ip[ip].urls)
            by_ip[ip].emails.extend(e for e in iocs.emails if e not in by_ip[ip].emails)
            by_ip[ip].cves.extend(c for c in iocs.cves if c not in by_ip[ip].cves)

        return by_ip
