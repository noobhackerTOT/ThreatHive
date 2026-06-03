"""Entry point for running individual honeypots."""

import asyncio
import logging
import sys

from threathive.collector import EventCollector
from threathive.config import settings
from threathive.redis_bridge import RedisBridge
from threathive.honeypots.ssh_honeypot import SSHHoneypot
from threathive.honeypots.http_honeypot import HTTPHoneypot
from threathive.honeypots.mysql_honeypot import MySQLHoneypot
from threathive.honeypots.redis_honeypot import RedisHoneypot

HONEYPOTS = {
    "ssh": (SSHHoneypot, settings.ssh_port),
    "http": (HTTPHoneypot, settings.http_port),
    "mysql": (MySQLHoneypot, settings.mysql_port),
    "redis": (RedisHoneypot, settings.redis_hp_port),
}


async def run_honeypot(protocol: str) -> None:
    """Start a single honeypot by protocol name."""
    if protocol not in HONEYPOTS:
        print(f"Unknown protocol: {protocol}")
        print(f"Available: {', '.join(HONEYPOTS)}")
        sys.exit(1)

    cls, port = HONEYPOTS[protocol]

    redis = RedisBridge()
    await redis.connect()
    collector = EventCollector(redis)
    await collector.connect()

    honeypot = cls(host="0.0.0.0", port=port, on_event=collector.add_event)
    await honeypot.start()
    logging.info("[%s] Honeypot running on port %d", protocol, port)

    try:
        await asyncio.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        await honeypot.stop()
        await collector.disconnect()
        await redis.disconnect()


async def run_all():
    """Start all honeypots concurrently."""
    redis = RedisBridge()
    await redis.connect()
    collector = EventCollector(redis)
    await collector.connect()

    tasks = []
    for proto, (cls, port) in HONEYPOTS.items():
        hp = cls(host="0.0.0.0", port=port, on_event=collector.add_event)
        tasks.append(hp.start())
        logging.info("[%s] Starting on port %d", proto, port)

    await asyncio.gather(*tasks)
    logging.info("All honeypots running")

    try:
        await asyncio.Event().wait()
    except KeyboardInterrupt:
        pass


async def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    if len(sys.argv) < 2:
        print("Usage: python -m threathive.run_honeypot <protocol>")
        print(f"Protocols: {', '.join(HONEYPOTS)}")
        print("         or 'all' to start all honeypots")
        sys.exit(1)

    protocol = sys.argv[1].lower()

    if protocol == "all":
        await run_all()
    else:
        await run_honeypot(protocol)


if __name__ == "__main__":
    asyncio.run(main())
