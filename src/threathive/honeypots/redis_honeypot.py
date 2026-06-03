"""Redis Honeypot — simulates Redis protocol to capture unauthorized access and attacks."""

import asyncio
import logging
import re

from .base_honeypot import BaseHoneypot

logger = logging.getLogger(__name__)

# Redis RESP protocol helpers


def _parse_resp(data: bytes) -> list[str]:
    """Parse Redis RESP protocol into a list of arguments."""
    if not data:
        return []
    text = data.decode("utf-8", errors="replace").strip()
    # Handle inline commands: "COMMAND arg1 arg2\r\n"
    if not text.startswith("*"):
        return text.split()
    # Handle multi-bulk: *N\r\n$len\r\narg\r\n...
    args = []
    lines = text.split("\r\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("*"):
            i += 1
            continue
        if line.startswith("$"):
            i += 1
            if i < len(lines):
                args.append(lines[i])
            i += 1
        else:
            i += 1
    return args


def _resp_ok() -> bytes:
    return b"+OK\r\n"


def _resp_pong() -> bytes:
    return b"+PONG\r\n"


def _resp_nil() -> bytes:
    return b"$-1\r\n"


def _resp_error(msg: str) -> bytes:
    return f"-ERR {msg}\r\n".encode()


def _resp_bulk(s: str) -> bytes:
    return f"${len(s)}\r\n{s}\r\n".encode()


def _resp_int(n: int) -> bytes:
    return f":{n}\r\n".encode()


def _resp_array(items: list[str]) -> bytes:
    parts = [f"*{len(items)}\r\n".encode()]
    for item in items:
        parts.append(_resp_bulk(item))
    return b"".join(parts)


FAKE_REDIS_INFO = """# Server
redis_version:6.2.13
redis_mode:standalone
os:Linux 5.15.0-91-generic x86_64
uptime_in_seconds:1204567

# Clients
connected_clients:1
maxclients:10000

# Memory
used_memory:1048576
used_memory_human:1.00M
maxmemory:0

# Keyspace
db0:keys=42,expires=3
"""


class RedisHoneypot(BaseHoneypot):
    """Redis protocol honeypot."""

    protocol_name = "redis"
    default_port = 6379

    async def handle_session(self, reader, writer, attacker_ip, attacker_port, session_id):
        """Handle a Redis client connection."""
        # Redis has no auth by default — let them in
        while True:
            try:
                data = await asyncio.wait_for(reader.read(4096), timeout=60)
                if not data:
                    break

                args = _parse_resp(data)
                if not args:
                    continue

                cmd = args[0].upper() if args else ""

                # Log the command
                payload = " ".join(args[:10])  # First 10 args
                await self.report_event(
                    attacker_ip, attacker_port,
                    action=f"cmd:{cmd.lower()}",
                    payload=payload[:500],
                    session_id=session_id,
                    raw_data={"command": cmd, "args": args},
                )

                # Handle commands
                if cmd == "PING":
                    writer.write(_resp_pong())
                elif cmd == "INFO":
                    writer.write(_resp_bulk(FAKE_REDIS_INFO))
                elif cmd == "SET":
                    # Especially interesting — SSH key injection
                    if len(args) >= 3:
                        key = args[1]
                        value = args[2]
                        if "ssh" in key.lower() or "cron" in key.lower():
                            logger.warning("[redis] SSRF/SSH-key attack from %s: %s",
                                           attacker_ip, key)
                        writer.write(_resp_ok())
                    else:
                        writer.write(_resp_error("wrong number of arguments"))
                elif cmd == "CONFIG":
                    if len(args) >= 2:
                        subcmd = args[1].upper()
                        if subcmd == "GET":
                            writer.write(_resp_array(["dir", "/var/lib/redis", "dbfilename", "dump.rdb"]))
                        elif subcmd == "SET":
                            logger.warning("[redis] CONFIG SET from %s: %s", attacker_ip, " ".join(args[2:]))
                            writer.write(_resp_ok())
                        else:
                            writer.write(_resp_error("Unknown CONFIG subcommand"))
                    else:
                        writer.write(_resp_error("wrong number of arguments"))
                elif cmd == "GET":
                    writer.write(_resp_bulk("ThreatHive_placeholder_value"))
                elif cmd == "KEYS":
                    writer.write(_resp_array(["session:123", "cache:user:1", "queue:jobs"]))
                elif cmd == "FLUSHALL" or cmd == "FLUSHDB":
                    writer.write(_resp_ok())
                elif cmd == "DBSIZE":
                    writer.write(_resp_int(42))
                elif cmd == "CLIENT":
                    writer.write(_resp_ok())
                elif cmd == "COMMAND":
                    writer.write(_resp_ok())
                elif cmd == "QUIT":
                    writer.write(_resp_ok())
                    break
                elif cmd == "AUTH":
                    # Capture password attempts
                    writer.write(_resp_error("ERR Client sent AUTH, but no password is set"))
                elif cmd == "SLAVEOF" or cmd == "REPLICAOF":
                    logger.warning("[redis] SLAVEOF/REPLICAOF from %s: %s", attacker_ip, " ".join(args[1:]))
                    writer.write(_resp_ok())
                elif cmd == "MODULE":
                    writer.write(_resp_error("ERR unknown command"))
                elif cmd == "EVAL" or cmd == "EVALSHA":
                    # Lua scripting — often abused for RCE
                    writer.write(_resp_ok())
                elif cmd == "DEBUG":
                    writer.write(_resp_error("ERR unknown command"))
                else:
                    writer.write(_resp_ok())

                await writer.drain()

            except asyncio.TimeoutError:
                break
            except (ConnectionResetError, BrokenPipeError):
                break
