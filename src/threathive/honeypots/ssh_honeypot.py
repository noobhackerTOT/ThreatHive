"""SSH Honeypot — simulates an SSH server to capture login attempts and commands."""

import asyncio
import logging
import uuid
from typing import Optional

import asyncssh

from .base_honeypot import BaseHoneypot
from ..models import AttackEvent

logger = logging.getLogger(__name__)


class _SSHServer(asyncssh.SSHServer):
    """Custom SSH server that accepts all credentials and logs everything."""

    def __init__(self, honeypot: "SSHHoneypot"):
        self._honeypot = honeypot
        self._attacker_ip = "unknown"
        self._attacker_port = 0
        self._session_id = str(uuid.uuid4())[:12]

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        peer = conn.get_extra_info("peername")
        if peer:
            self._attacker_ip = peer[0]
            self._attacker_port = peer[1]
        self._session_id = str(uuid.uuid4())[:12]
        logger.info("[ssh] SSH session from %s:%d (sid=%s)",
                     self._attacker_ip, self._attacker_port, self._session_id)

    def connection_lost(self, exc: Optional[Exception]) -> None:
        if exc:
            logger.debug("[ssh] Connection %s lost: %s", self._session_id, exc)

    def begin_auth(self, username: str) -> bool:
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        asyncio.create_task(self._report(
            "login_attempt",
            f"user={username} password={password}",
        ))
        return False  # Always reject to collect more attempts

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        asyncio.create_task(self._report(
            "pubkey_attempt",
            f"user={username} key_algo={key.get_algorithm()}",
        ))
        return False

    def session_requested(self) -> bool:
        return True

    def shell_requested(self) -> bool:
        return True

    def exec_requested(self, command: str) -> bool:
        asyncio.create_task(self._report("exec_attempt", command))
        return False

    def subsystem_requested(self, subsystem: str) -> bool:
        return False

    async def _report(self, action: str, payload: str) -> None:
        await self._honeypot.report_event(
            attacker_ip=self._attacker_ip,
            attacker_port=self._attacker_port,
            action=action,
            payload=payload,
            session_id=self._session_id,
            raw_data={"action": action, "payload": payload},
        )


class SSHHoneypot(BaseHoneypot):
    """SSH protocol honeypot using asyncssh for full SSH protocol simulation."""

    protocol_name = "ssh"
    default_port = 2222

    async def start(self) -> None:
        """Start the SSH honeypot server using asyncssh."""
        host_key = self._ensure_host_key()

        self._server = await asyncssh.create_server(
            host=self.host,
            port=self.port,
            server_host_keys=[host_key],
            server_factory=self._server_factory,
        )
        self._running = True
        logger.info("[ssh] Honeypot listening on %s:%d", self.host, self.port)

    async def stop(self) -> None:
        """Stop the SSH honeypot."""
        self._running = False
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            logger.info("[ssh] Honeypot stopped")

    def _server_factory(self) -> _SSHServer:
        """Create a new SSH server instance for each connection."""
        return _SSHServer(self)

    async def handle_session(self, reader, writer, attacker_ip, attacker_port, session_id):
        """Not used — SSH honeypot uses asyncssh's server API instead."""
        pass

    @staticmethod
    def _ensure_host_key() -> asyncssh.SSHKey:
        """Generate or load an SSH host key."""
        import tempfile
        import os

        key_path = os.path.join(tempfile.gettempdir(), "threathive_ssh_host_key")
        try:
            key = asyncssh.read_private_key(key_path)
        except (OSError, asyncssh.KeyImportError):
            key = asyncssh.generate_private_key("ssh-rsa", comment="threathive")
            key.write_private_key(key_path)
        return key
