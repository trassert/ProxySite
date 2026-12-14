"""
Ping checker for MTProto proxies.

The checker verifies the proxy protocol itself instead of trusting any server
that happens to answer on the port:

- FakeTLS proxies must return a ServerHello with a valid HMAC signature;
- plain and ``dd`` proxies must relay a real ``req_pq_multi`` to Telegram and
  return ``resPQ``.

A bare TCP connection is only reported as an ambiguous fallback warning.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import os
import random
import ssl
import struct
import time
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import parse_qs, urlparse

from telethon.crypto import AESModeCTR

from config import config
from fake_tls import TDLibHello, read_server_hello, verify_server_hello
from models import PingStatus, ProxyType
from security import BlockedHostError, resolve_public_host


class ProxyMode(StrEnum):
    """Transport mode derived from the secret."""

    DEFAULT = "default"
    OBFUSCATED = "obfuscated"
    FAKE_TLS = "fake_tls"


@dataclass
class PingResult:
    """Result of a ping check."""

    ping_ms: int | None
    status: PingStatus
    tcp_ok: bool
    dns_ok: bool
    is_fallback: bool
    tcp_ping_ms: int | None = None


_NETWORK_ERRORS = (
    TimeoutError,
    asyncio.TimeoutError,
    ConnectionRefusedError,
    OSError,
    asyncio.IncompleteReadError,
)


class PingChecker:
    """Protocol-aware ping checker for MTProto and WEB proxies."""

    HANDSHAKE_LEN = 64
    PROTO_TAG_POS = 56
    DC_IDX_POS = 60
    RESERVED_FIRST = (b"\xef",)
    RESERVED_BEGINNINGS = (
        b"PVrG",
        b"GET ",
        b"POST",
        b"\xee\xee\xee\xee",
        b"\xdd\xdd\xdd\xdd",
        b"\x16\x03\x01\x02",
    )
    RESERVED_TAIL = (b"\x00\x00\x00\x00",)
    PROTO_TAG_ABRIDGED = b"\xef\xef\xef\xef"
    PROTO_TAG_SECURE = b"\xdd\xdd\xdd\xdd"
    REQ_PQ_MULTI = 0xBE7E8EF1
    RES_PQ = b"\x63\x24\x16\x05"

    @classmethod
    async def check(
        cls,
        server: str,
        port: int,
        secret: str | None = None,
        proxy_type: ProxyType = ProxyType.MT_PROTO,
    ) -> PingResult:
        """Check proxy availability at the protocol level."""
        try:
            resolved = await resolve_public_host(server)
        except BlockedHostError:
            return cls._failed()

        connect_host = resolved[0]
        secret = cls._normalize_secret(secret)
        timeout = config.ping.timeout_seconds
        deadline = asyncio.get_running_loop().time() + timeout

        if proxy_type == ProxyType.WEB:
            probe_ok, ping_ms = await cls._webproxy_get_check(
                server, secret, deadline, connect_host=connect_host
            )
        elif not secret:
            probe_ok, ping_ms = None, None
        else:
            probe_ok, ping_ms = await cls._mtproto_probe(
                connect_host, port, secret, deadline
            )

        if probe_ok is True:
            return cls._protocol_success(ping_ms)
        if probe_ok is False:
            return cls._failed()

        tcp_ok, tcp_ping_ms = await cls._tcp_check(
            connect_host, port, time_limit=timeout
        )
        if tcp_ok:
            return cls._fallback_success(tcp_ping_ms)
        return cls._failed()

    @classmethod
    async def _mtproto_probe(
        cls, host: str, port: int, secret: str, deadline: float
    ) -> tuple[bool | None, int | None]:
        mode = cls._detect_mode(secret)
        if mode == ProxyMode.FAKE_TLS:
            return await cls._fake_tls_check(host, port, secret, deadline)
        return await cls._mtproto_handshake_check(host, port, secret, mode, deadline)

    @classmethod
    async def _mtproto_handshake_check(
        cls,
        host: str,
        port: int,
        secret: str,
        mode: ProxyMode,
        deadline: float,
    ) -> tuple[bool | None, int | None]:
        """Perform obfuscated2 handshake and verify the proxy returns ``resPQ``."""
        loop = asyncio.get_running_loop()
        writer = None
        try:
            remaining = deadline - loop.time()
            if remaining <= 0:
                return None, None
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=remaining
            )
            start = loop.time()
            key = cls._secret_key(secret, mode)
            handshake, encryptor, decryptor = cls._build_handshake(key, mode)
            writer.write(handshake)
            framed = cls._frame(cls._unencrypted_req_pq(), mode)
            writer.write(encryptor.encrypt(framed))
            await asyncio.wait_for(writer.drain(), max(deadline - loop.time(), 0.01))
            response = await cls._read_payload(reader, decryptor, mode, deadline)
            ping_ms = int((loop.time() - start) * 1000)
            return cls._is_respq(response), ping_ms
        except _NETWORK_ERRORS:
            return False, None
        except (ValueError, struct.error):
            return False, None
        finally:
            await cls._close_writer(writer)

    @classmethod
    async def _fake_tls_check(
        cls, host: str, port: int, secret: str, deadline: float
    ) -> tuple[bool | None, int | None]:
        """Verify a FakeTLS proxy by checking the ServerHello HMAC."""
        loop = asyncio.get_running_loop()
        hello = TDLibHello(secret)
        writer = None
        try:
            remaining = deadline - loop.time()
            if remaining <= 0:
                return None, None
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=remaining
            )
            start = loop.time()
            writer.write(hello.build())
            await asyncio.wait_for(writer.drain(), max(deadline - loop.time(), 0.01))
            records = await read_server_hello(reader, max(deadline - loop.time(), 0.01))
            if not records:
                return None, None
            ping_ms = int((loop.time() - start) * 1000)
            verified = verify_server_hello(
                hello.secret, hello.client_random, records, hello.session_id
            )
        except _NETWORK_ERRORS:
            return False, None
        else:
            return verified, ping_ms if verified else None
        finally:
            await cls._close_writer(writer)

    @classmethod
    async def _webproxy_get_check(
        cls,
        server: str,
        secret: str | None,
        deadline: float,
        *,
        connect_host: str | None = None,
    ) -> tuple[bool | None, int | None]:
        """Check the webproxy HTTPS bridge with its real entry point."""
        if not secret:
            return False, None
        try:
            secret_bytes = bytes.fromhex(secret)
        except ValueError:
            return False, None

        context = b"tdesktop-web-proxy-bridge-v1\n" + server.encode("ascii")
        bridge = (
            base64.urlsafe_b64encode(
                hmac.new(secret_bytes, context, hashlib.sha256).digest()
            )
            .rstrip(b"=")
            .decode("ascii")
        )
        request = (
            f"GET /?bridge={bridge} HTTP/1.1\r\n"
            f"Host: {server}\r\n"
            "Connection: close\r\n"
            "User-Agent: Mozilla/5.0\r\n\r\n"
        ).encode("ascii")
        loop = asyncio.get_running_loop()
        start = loop.time()
        writer = None
        try:
            remaining = deadline - loop.time()
            if remaining <= 0:
                return None, None
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    connect_host or server,
                    443,
                    ssl=ssl.create_default_context(),
                    server_hostname=server,
                ),
                timeout=remaining,
            )
            writer.write(request)
            await asyncio.wait_for(writer.drain(), max(deadline - loop.time(), 0.01))
            header = await asyncio.wait_for(
                reader.readuntil(b"\r\n\r\n"), max(deadline - loop.time(), 0.01)
            )
            status = header.split(b" ", 2)[1]
            ping_ms = int((loop.time() - start) * 1000)
            return status.startswith((b"2", b"3")), ping_ms
        except (*_NETWORK_ERRORS, ssl.SSLError, UnicodeError, ValueError):
            return None, None
        finally:
            await cls._close_writer(writer)

    @classmethod
    def _build_handshake(
        cls, secret: bytes, mode: ProxyMode
    ) -> tuple[bytes, AESModeCTR, AESModeCTR]:
        """Build the 64-byte obfuscated2 handshake and stream ciphers."""
        random_bytes = bytearray(os.urandom(cls.HANDSHAKE_LEN))
        while True:
            if random_bytes[:1] in cls.RESERVED_FIRST:
                random_bytes[0] = os.urandom(1)[0]
                continue
            if random_bytes[:4] in cls.RESERVED_BEGINNINGS:
                random_bytes[:4] = os.urandom(4)
                continue
            if random_bytes[4:8] in cls.RESERVED_TAIL:
                random_bytes[4:8] = os.urandom(4)
                continue
            break
        reversed_bytes = bytes(random_bytes[55:7:-1])
        encryptor = AESModeCTR(
            hashlib.sha256(bytes(random_bytes[8:40]) + secret).digest(),
            bytes(random_bytes[40:56]),
        )
        decryptor = AESModeCTR(
            hashlib.sha256(reversed_bytes[:32] + secret).digest(),
            reversed_bytes[32:48],
        )
        tag = (
            cls.PROTO_TAG_SECURE
            if mode == ProxyMode.OBFUSCATED
            else cls.PROTO_TAG_ABRIDGED
        )
        random_bytes[cls.PROTO_TAG_POS : cls.PROTO_TAG_POS + 4] = tag
        random_bytes[cls.DC_IDX_POS : cls.DC_IDX_POS + 2] = random.randint(
            1, 5
        ).to_bytes(2, "little", signed=True)
        random_bytes[cls.PROTO_TAG_POS :] = encryptor.encrypt(bytes(random_bytes))[
            cls.PROTO_TAG_POS :
        ]
        return bytes(random_bytes), encryptor, decryptor

    @classmethod
    def _unencrypted_req_pq(cls) -> bytes:
        body = struct.pack("<I", cls.REQ_PQ_MULTI) + os.urandom(16)
        msg_id = (int(time.time()) << 32) | (random.getrandbits(30) << 2)
        header = struct.pack("<Q", msg_id) + struct.pack("<i", len(body))
        return b"\x00" * 8 + header + body

    @classmethod
    def _frame(cls, payload: bytes, mode: ProxyMode) -> bytes:
        if mode == ProxyMode.OBFUSCATED:
            pad = random.randint(0, 3)
            framed = payload + os.urandom(pad)
            return len(framed).to_bytes(4, "little") + framed
        length = len(payload) // 4
        if length < 0x7F:
            return bytes([length]) + payload
        return b"\x7f" + length.to_bytes(3, "little") + payload

    @classmethod
    async def _read_payload(
        cls,
        reader: asyncio.StreamReader,
        decryptor: AESModeCTR,
        mode: ProxyMode,
        deadline: float,
    ) -> bytes:
        if mode == ProxyMode.OBFUSCATED:
            raw = decryptor.encrypt(await cls._read_exactly(reader, 4, deadline))
            length = int.from_bytes(raw, "little") & 0x7FFFFFFF
            data = decryptor.encrypt(await cls._read_exactly(reader, length, deadline))
            pad = length % 4
            return data[:-pad] if pad else data
        first = decryptor.encrypt(await cls._read_exactly(reader, 1, deadline))
        length = first[0]
        if length == 0x7F:
            tail = decryptor.encrypt(await cls._read_exactly(reader, 3, deadline))
            length = int.from_bytes(tail, "little")
        return decryptor.encrypt(await cls._read_exactly(reader, length * 4, deadline))

    @classmethod
    async def _read_exactly(
        cls, reader: asyncio.StreamReader, size: int, deadline: float
    ) -> bytes:
        loop = asyncio.get_running_loop()
        remaining = deadline - loop.time()
        if remaining <= 0:
            msg = "Ping deadline exceeded"
            raise TimeoutError(msg)
        return await asyncio.wait_for(reader.readexactly(size), timeout=remaining)

    @classmethod
    def _is_respq(cls, payload: bytes) -> bool:
        if len(payload) < 24 or payload[20:24] != cls.RES_PQ:
            return False
        return struct.unpack("<i", payload[16:20])[0] == len(payload) - 20

    @classmethod
    async def _tcp_check(
        cls, host: str, port: int, *, time_limit: float | None = None
    ) -> tuple[bool, int | None]:
        loop = asyncio.get_running_loop()
        deadline = cls._deadline(time_limit)
        writer = None
        try:
            remaining = deadline - loop.time()
            if remaining <= 0:
                return False, None
            start = loop.time()
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=remaining
            )
        except _NETWORK_ERRORS:
            return False, None
        else:
            return True, int((loop.time() - start) * 1000)
        finally:
            await cls._close_writer(writer)

    @classmethod
    def _normalize_secret(cls, secret: str | None) -> str | None:
        """Normalize a raw secret or a proxy link into lowercase hex."""
        if secret is None:
            return None
        value = str(secret).strip()
        if not value:
            return None
        if "secret=" in value or "://" in value:
            try:
                parsed = urlparse(value if "://" in value else f"https://{value}")
                query = parse_qs(parsed.query)
                if query.get("secret"):
                    value = query["secret"][0]
            except ValueError:
                pass
        value = "".join(value.strip().lower().removeprefix("0x").split())
        if (
            not value
            or len(value) % 2
            or any(c not in "0123456789abcdef" for c in value)
        ):
            return None
        return value

    @classmethod
    def _detect_mode(cls, secret: str) -> ProxyMode:
        if secret.startswith("ee") and len(secret) >= 36:
            return ProxyMode.FAKE_TLS
        if secret.startswith("dd") and len(secret) == 34:
            return ProxyMode.OBFUSCATED
        return ProxyMode.DEFAULT

    @classmethod
    def _secret_key(cls, secret: str, mode: ProxyMode) -> bytes:
        if mode == ProxyMode.OBFUSCATED:
            return bytes.fromhex(secret[2:34])
        return bytes.fromhex(secret[:32])

    @classmethod
    def _deadline(cls, timeout: float | None) -> float:
        loop = asyncio.get_running_loop()
        if timeout is None:
            timeout = config.ping.timeout_seconds
        return loop.time() + max(0.0, float(timeout))

    @classmethod
    async def _close_writer(cls, writer: asyncio.StreamWriter | None) -> None:
        if writer is None:
            return
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass

    @classmethod
    def _protocol_success(cls, ping_ms: int | None) -> PingResult:
        return PingResult(
            ping_ms=ping_ms,
            status=cls._status_for_ping(ping_ms),
            tcp_ok=True,
            dns_ok=True,
            is_fallback=False,
        )

    @classmethod
    def _fallback_success(cls, ping_ms: int | None) -> PingResult:
        return PingResult(
            ping_ms=ping_ms,
            status=PingStatus.WARNING,
            tcp_ok=True,
            dns_ok=False,
            is_fallback=True,
            tcp_ping_ms=ping_ms,
        )

    @classmethod
    def _failed(cls) -> PingResult:
        return PingResult(
            ping_ms=None,
            status=PingStatus.FAILED,
            tcp_ok=False,
            dns_ok=False,
            is_fallback=False,
        )

    @classmethod
    def _status_for_ping(cls, ping_ms: int | None) -> PingStatus:
        if ping_ms is not None and ping_ms <= config.ping.ok_threshold_ms:
            return PingStatus.OK
        return PingStatus.WARNING
