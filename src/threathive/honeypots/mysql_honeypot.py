"""MySQL Honeypot — simulates MySQL wire protocol to capture auth and queries."""

import asyncio
import hashlib
import logging
import os
import struct
import uuid

from .base_honeypot import BaseHoneypot

logger = logging.getLogger(__name__)

# MySQL protocol constants
COM_QUERY = 0x03
COM_QUIT = 0x01
COM_PING = 0x0E
CLIENT_PROTOCOL_41 = 0x200
CLIENT_SECURE_CONNECTION = 0x8000
CLIENT_PLUGIN_AUTH = 0x80000
SERVER_VERSION = "5.7.42-log"
AUTH_PLUGIN = "mysql_native_password"
SERVER_CAPABILITIES = (
    CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH | 0x0002 | 0x0004 | 0x0800
)
STATUS_AUTOCOMMIT = 0x0002
CHARSET_UTF8 = 0x21  # utf8_general_ci


def _build_handshake(salt: bytes) -> bytes:
    """Build MySQL 5.7 handshake packet (Protocol::HandshakeV10)."""
    protocol_version = 10
    server_version = SERVER_VERSION.encode() + b"\x00"
    connection_id = struct.pack("<I", os.getpid() % 0xFFFFFFFF)
    auth_plugin_data_part1 = salt[:8] + b"\x00"
    capability_flags_lower = struct.pack("<H", SERVER_CAPABILITIES & 0xFFFF)
    charset = struct.pack("<B", CHARSET_UTF8)
    status_flags = struct.pack("<H", STATUS_AUTOCOMMIT)
    capability_flags_upper = struct.pack("<H", (SERVER_CAPABILITIES >> 16) & 0xFFFF)
    auth_plugin_data_len = len(salt) + 1
    reserved = b"\x00" * 10
    auth_plugin_data_part2 = salt[8:] + b"\x00" * (13 - len(salt[8:]))
    auth_plugin_name = AUTH_PLUGIN.encode() + b"\x00"

    payload = (
        struct.pack("<B", protocol_version)
        + server_version
        + connection_id
        + auth_plugin_data_part1
        + capability_flags_lower
        + charset
        + status_flags
        + capability_flags_upper
        + struct.pack("<B", auth_plugin_data_len)
        + reserved
        + auth_plugin_data_part2
        + auth_plugin_name
    )
    return _build_packet(0, payload)


def _build_packet(seq: int, payload: bytes) -> bytes:
    """Build a MySQL packet (3-byte length + 1-byte seq + payload)."""
    length = len(payload)
    return struct.pack("<I", length)[:3] + struct.pack("<B", seq) + payload


def _build_ok(seq: int, affected_rows: int = 0, info: str = "") -> bytes:
    """Build MySQL OK packet."""
    payload = struct.pack("<B", 0x00)  # OK header
    payload += _encode_lenenc(affected_rows)
    payload += _encode_lenenc(0)  # last_insert_id
    payload += struct.pack("<H", STATUS_AUTOCOMMIT)
    payload += struct.pack("<H", 0)  # warnings
    if info:
        payload += info.encode() + b"\x00"
    return _build_packet(seq, payload)


def _build_err(seq: int, code: int, message: str) -> bytes:
    """Build MySQL ERR packet."""
    sqlstate = b"HY000"
    payload = struct.pack("<B", 0xFF)  # ERR header
    payload += struct.pack("<H", code)
    payload += b"#" + sqlstate
    payload += message.encode()
    return _build_packet(seq, payload)


def _build_eof(seq: int) -> bytes:
    """Build MySQL EOF packet."""
    payload = struct.pack("<B", 0xFE)
    payload += struct.pack("<H", 0)  # warnings
    payload += struct.pack("<H", STATUS_AUTOCOMMIT)
    return _build_packet(seq, payload)


def _build_column_def(seq: int, name: str, table: str = "dual") -> bytes:
    """Build a column definition packet."""
    payload = b"def"
    payload += table.encode() + b"\x00"
    payload += table.encode() + b"\x00"
    payload += table.encode() + b"\x00"
    payload += name.encode() + b"\x00"
    payload += name.encode() + b"\x00"
    payload += struct.pack("<B", 0x0C)  # length of fixed fields
    payload += struct.pack("<H", CHARSET_UTF8)
    payload += struct.pack("<I", 255)  # column length
    payload += struct.pack("<B", 0xFD)  # type: VAR_STRING
    payload += struct.pack("<H", 0)  # flags
    payload += struct.pack("<B", 0)  # decimals
    payload += b"\x00\x00"  # filler
    return _build_packet(seq, payload)


def _build_text_resultset(seq: int, columns: list[str], rows: list[list[str]]) -> bytes:
    """Build a complete text protocol result set."""
    data = bytearray()

    # Column count
    data += _build_packet(seq, _encode_lenenc(len(columns)))
    seq = (seq + 1) % 256

    # Column definitions
    for col in columns:
        data += _build_column_def(seq, col)
        seq = (seq + 1) % 256

    # EOF
    data += _build_eof(seq)
    seq = (seq + 1) % 256

    # Rows
    for row in rows:
        payload = b"".join(_encode_lenenc_str(v) for v in row)
        data += _build_packet(seq, payload)
        seq = (seq + 1) % 256

    # EOF
    data += _build_eof(seq)
    return bytes(data)


def _encode_lenenc(value: int) -> bytes:
    """Encode integer in MySQL length-encoded format."""
    if value < 251:
        return struct.pack("<B", value)
    elif value < 65536:
        return b"\xFC" + struct.pack("<H", value)
    elif value < 16777216:
        return b"\xFD" + struct.pack("<I", value)[:3]
    else:
        return b"\xFE" + struct.pack("<Q", value)


def _encode_lenenc_str(s: str) -> bytes:
    """Encode string in MySQL length-encoded format."""
    encoded = s.encode()
    return _encode_lenenc(len(encoded)) + encoded


def _parse_handshake_response(data: bytes) -> dict:
    """Parse client handshake response to extract username and auth data."""
    result = {"username": "", "auth_data": "", "database": ""}
    try:
        pos = 4  # skip capability flags (4 bytes)
        pos += 4  # skip max packet size
        pos += 1  # skip charset
        pos += 23  # skip reserved
        # username (null-terminated)
        end = data.find(b"\x00", pos)
        if end >= 0:
            result["username"] = data[pos:end].decode("utf-8", errors="replace")
            pos = end + 1
        # auth response length
        if pos < len(data):
            auth_len = data[pos]
            pos += 1
            if pos + auth_len <= len(data):
                result["auth_data"] = data[pos:pos + auth_len].hex()
                pos += auth_len
        # database
        if pos < len(data):
            end = data.find(b"\x00", pos)
            if end >= 0:
                result["database"] = data[pos:end].decode("utf-8", errors="replace")
    except Exception as e:
        logger.debug("[mysql] Error parsing handshake: %s", e)
    return result


class MySQLHoneypot(BaseHoneypot):
    """MySQL protocol honeypot."""

    protocol_name = "mysql"
    default_port = 3306

    async def handle_session(self, reader, writer, attacker_ip, attacker_port, session_id):
        """Handle a MySQL client connection."""
        # Generate random salt
        salt = os.urandom(20)

        # Send handshake
        handshake = _build_handshake(salt)
        writer.write(handshake)
        await writer.drain()

        try:
            # Read handshake response
            header = await asyncio.wait_for(reader.readexactly(4), timeout=10)
            length = header[0] | (header[1] << 8) | (header[2] << 16)
            seq = header[3]
            hr_data = await asyncio.wait_for(reader.readexactly(length), timeout=10)

            parsed = _parse_handshake_response(header + hr_data)
            if parsed["username"]:
                await self.report_event(
                    attacker_ip, attacker_port,
                    action="login_attempt",
                    payload=f"user={parsed['username']} db={parsed['database']}",
                    session_id=session_id,
                    raw_data={"username": parsed["username"],
                              "database": parsed["database"],
                              "auth_hash": parsed["auth_data"]},
                )

            # Send ERR — access denied (always)
            writer.write(_build_err(2, 1045,
                f"Access denied for user '{parsed['username']}'@'{attacker_ip}' (using password: YES)"))
            await writer.drain()

            # Many attackers will try again, so read more
            while True:
                header = await asyncio.wait_for(reader.readexactly(4), timeout=30)
                length = header[0] | (header[1] << 8) | (header[2] << 16)
                seq = header[3]
                cmd_data = await asyncio.wait_for(reader.readexactly(length), timeout=10)

                if len(cmd_data) > 0:
                    cmd = cmd_data[0]
                    if cmd == COM_QUERY:
                        query = cmd_data[1:].decode("utf-8", errors="replace")
                        await self.report_event(
                            attacker_ip, attacker_port,
                            action="query",
                            payload=query[:500],
                            session_id=session_id,
                            raw_data={"query": query, "seq": seq},
                        )
                        writer.write(_build_err(seq + 1, 1045,
                            "Access denied for user (using password: YES)"))
                        await writer.drain()
                    elif cmd == COM_QUIT:
                        break
                    elif cmd == COM_PING:
                        writer.write(_build_ok(seq + 1))
                        await writer.drain()
                    else:
                        # Unknown command, send OK to keep them interested
                        writer.write(_build_ok(seq + 1))
                        await writer.drain()

        except asyncio.TimeoutError:
            pass
        except (ConnectionResetError, BrokenPipeError):
            pass
