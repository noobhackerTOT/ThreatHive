"""Honeypot base class providing async TCP server foundation."""

import asyncio
import json
import logging
import uuid
from typing import Optional, Callable, Awaitable

from ..models import AttackEvent

logger = logging.getLogger(__name__)


class BaseHoneypot:
    """Base class for all protocol honeypots.

    Provides async TCP server lifecycle, connection handling,
    and event reporting infrastructure.
    """

    protocol_name: str = "unknown"
    default_port: int = 0

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: Optional[int] = None,
        on_event: Optional[Callable[[AttackEvent], Awaitable[None]]] = None,
    ):
        self.host = host
        self.port = port or self.default_port
        self.on_event = on_event
        self._server: Optional[asyncio.AbstractServer] = None
        self._running = False

    async def start(self) -> None:
        """Start the honeypot server."""
        self._server = await asyncio.start_server(
            self._handle_client, self.host, self.port
        )
        self._running = True
        addr = self._server.sockets[0].getsockname()
        logger.info("[%s] Honeypot listening on %s:%d", self.protocol_name, addr[0], addr[1])

    async def stop(self) -> None:
        """Stop the honeypot server."""
        self._running = False
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            logger.info("[%s] Honeypot stopped", self.protocol_name)

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """Handle an incoming TCP connection."""
        peer = writer.get_extra_info("peername")
        attacker_ip = peer[0] if peer else "unknown"
        attacker_port = peer[1] if peer else 0
        session_id = str(uuid.uuid4())[:12]

        logger.info("[%s] Connection from %s:%d (session=%s)",
                     self.protocol_name, attacker_ip, attacker_port, session_id)

        try:
            await self.handle_session(reader, writer, attacker_ip, attacker_port, session_id)
        except asyncio.CancelledError:
            pass
        except ConnectionResetError:
            logger.debug("[%s] Connection reset by %s:%d", self.protocol_name, attacker_ip, attacker_port)
        except Exception as e:
            logger.error("[%s] Error handling %s:%d: %s", self.protocol_name, attacker_ip, attacker_port, e)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def handle_session(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        attacker_ip: str,
        attacker_port: int,
        session_id: str,
    ) -> None:
        """Override in subclasses to implement protocol-specific interaction."""
        raise NotImplementedError

    async def report_event(
        self,
        attacker_ip: str,
        attacker_port: int,
        action: str,
        payload: str = "",
        session_id: str = "",
        raw_data: dict | None = None,
    ) -> None:
        """Report an attack event to the collector callback."""
        if self.on_event:
            event = AttackEvent(
                attacker_ip=attacker_ip,
                attacker_port=attacker_port,
                protocol=self.protocol_name,
                honeypot_port=self.port,
                action=action,
                payload=payload,
                session_id=session_id,
                raw_data=json.dumps(raw_data) if raw_data else "",
            )
            await self.on_event(event)

    @property
    def is_running(self) -> bool:
        return self._running
