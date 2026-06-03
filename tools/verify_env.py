"""Verify all ThreatHive modules import correctly."""
import sys
sys.path.insert(0, r"D:\codingspace\threathive\src")

from threathive.models import AttackEvent, AttackSession, IPIntel, Alert, Severity, init_db, SCHEMA_SQL
from threathive.config import settings
from threathive.collector import EventCollector
from threathive.redis_bridge import RedisBridge
from threathive.honeypots.base_honeypot import BaseHoneypot
from threathive.honeypots.ssh_honeypot import SSHHoneypot

print("[OK] All imports successful")
print(f"  DB path:       {settings.db_path}")
print(f"  Redis:         {settings.redis_host}:{settings.redis_port}")
print(f"  Redis channel: {settings.redis_channel}")
print(f"  API port:      {settings.api_port}")
print(f"  SSH port:      {settings.ssh_port}")
print(f"  HTTP port:     {settings.http_port}")
print(f"  MySQL port:    {settings.mysql_port}")
print(f"  Redis HP port: {settings.redis_hp_port}")

# Test SQLite init
conn = init_db(":memory:")
tables = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
print(f"\n[OK] SQLite schema created ({len(tables)} tables): {[t[0] for t in tables]}")
conn.close()

print("\n[OK] Environment verification complete")
