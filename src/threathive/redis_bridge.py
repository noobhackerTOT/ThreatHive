"""Redis bridge for pub/sub messaging and caching."""

import json
import logging
from typing import AsyncIterator, Optional

import redis.asyncio as redis

from .config import settings

logger = logging.getLogger(__name__)


class RedisBridge:
    """Manages Redis connections for pub/sub and caching."""

    def __init__(self):
        self._client: Optional[redis.Redis] = None
        self._pubsub: Optional[redis.client.PubSub] = None

    async def connect(self) -> None:
        """Connect to Redis."""
        self._client = redis.Redis(
            host=settings.redis_host,
            port=settings.redis_port,
            db=settings.redis_db,
            decode_responses=True,
        )
        await self._client.ping()
        logger.info("Redis connected on %s:%d", settings.redis_host, settings.redis_port)

    async def disconnect(self) -> None:
        """Disconnect from Redis."""
        if self._pubsub:
            await self._pubsub.close()
        if self._client:
            await self._client.close()
        logger.info("Redis disconnected")

    async def publish(self, channel: str, data: dict) -> int:
        """Publish a JSON message to a channel. Returns number of subscribers that received it."""
        message = json.dumps(data, ensure_ascii=False)
        return await self._client.publish(channel, message)

    async def publish_event(self, event: dict) -> int:
        """Publish an attack event to the configured events channel."""
        return await self.publish(settings.redis_channel, event)

    async def subscribe(self, channel: str) -> AsyncIterator[dict]:
        """Subscribe to a channel and yield parsed JSON messages."""
        self._pubsub = self._client.pubsub()
        await self._pubsub.subscribe(channel)
        logger.info("Subscribed to channel: %s", channel)
        try:
            async for message in self._pubsub.listen():
                if message["type"] == "message":
                    yield json.loads(message["data"])
        finally:
            await self._pubsub.unsubscribe(channel)

    async def cache_get(self, key: str) -> Optional[str]:
        """Get a cached value."""
        return await self._client.get(key)

    async def cache_set(self, key: str, value: str, ttl: int = 3600) -> None:
        """Set a cached value with TTL in seconds."""
        await self._client.setex(key, ttl, value)

    @property
    def client(self) -> redis.Redis:
        if self._client is None:
            raise RuntimeError("Redis not connected. Call connect() first.")
        return self._client
