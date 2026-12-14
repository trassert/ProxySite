"""FakeTLS helpers and Telethon transport for MTProto proxies."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import os
import random
import time

from telethon.network.connection.tcpmtproxy import (
    ConnectionTcpMTProxyRandomizedIntermediate,
)

SYSTEM_RANDOM = random.SystemRandom()
CURVE_PRIME = 2**255 - 19
CURVE_A24 = 121665
DIGEST_POS = 11
DIGEST_LEN = 32


def parse_secret(value: str) -> tuple[bytes, bytes]:
    """Split a FakeTLS secret into the 16-byte key and the SNI domain."""
    text = str(value).strip().removeprefix("0x")
    candidates: list[bytes] = []
    for candidate in (text, f"ee{text}"):
        try:
            candidates.append(bytes.fromhex(candidate))
        except ValueError:
            continue
    if not candidates:
        padded = text + "=" * (-len(text) % 4)
        for decoder in (base64.urlsafe_b64decode, base64.b64decode):
            try:
                candidates.append(decoder(padded.encode("ascii")))
            except (ValueError, UnicodeError):
                continue
    for raw in candidates:
        if raw[:1] == b"\xee" and len(raw) >= 17:
            return raw[1:17], raw[17:]
    msg = "FakeTLS secret must start with ee and contain a domain"
    raise ValueError(msg)


def _hmac(secret: bytes, message: bytes) -> bytes:
    return hmac.new(secret, message, hashlib.sha256).digest()


def _xor_time(digest: bytes) -> bytes:
    timestamp = int(time.time()).to_bytes(4, "little")
    tail = bytes(digest[28 + i] ^ timestamp[i] for i in range(4))
    return digest[:28] + tail


def _grease(size: int = 7) -> bytes:
    value = bytearray()
    while len(value) < size:
        byte = (SYSTEM_RANDOM.randrange(256) & 0xF0) + 0x0A
        if value and value[-1] == byte:
            byte ^= 0x10
        value.append(byte)
    return bytes(value)


def _fake_x25519_public_key() -> bytes:
    scalar = SYSTEM_RANDOM.randrange(CURVE_PRIME)
    return ((scalar * scalar) % CURVE_PRIME).to_bytes(32, "little")


class TDLibHello:
    """TDLib-compatible FakeTLS ClientHello used by real MTProxy servers."""

    def __init__(self, secret: str) -> None:
        self.secret, self.domain = parse_secret(secret)
        self.client_random = b""
        self.session_id = b""

    def build(self) -> bytes:
        """Build the ClientHello with the HMAC timestamp in its random field."""
        grease = _grease()
        session_id = os.urandom(32)
        data = bytearray()
        scopes: list[int] = []

        def put(blob: bytes) -> None:
            data.extend(blob)

        def begin_scope() -> None:
            scopes.append(len(data))
            data.extend(b"\x00\x00")

        def end_scope() -> None:
            start = scopes.pop()
            data[start : start + 2] = (len(data) - start - 2).to_bytes(2, "big")

        def grease_pair(seed: int) -> None:
            value = grease[seed]
            put(bytes((value, value)))

        def key() -> None:
            put(_fake_x25519_public_key())

        def ech_payload() -> None:
            put(os.urandom(SYSTEM_RANDOM.randrange(0, 4) * 32 + 144))

        def padding() -> None:
            size = 513 - len(data)
            if size > 0:
                put(b"\x00\x15")
                begin_scope()
                put(b"\x00" * size)
                end_scope()

        def sni() -> None:
            put(b"\x00\x00")
            begin_scope()
            begin_scope()
            put(b"\x00")
            begin_scope()
            put(bytes(self.domain[:255]))
            end_scope()
            end_scope()
            end_scope()

        def ech() -> None:
            put(b"\xfe\x0d")
            begin_scope()
            put(b"\x00\x00\x01\x00\x01")
            put(os.urandom(1))
            put(b"\x00\x20")
            put(os.urandom(32))
            begin_scope()
            ech_payload()
            end_scope()
            end_scope()

        def key_share() -> None:
            put(b"\x00\x33\x04\xef\x04\xed")
            grease_pair(4)
            put(b"\x00\x01\x00\x11\xec\x04\xc0")
            put(os.urandom(1184))
            key()
            put(b"\x00\x1d\x00\x20")
            key()

        extensions = [
            sni,
            lambda: put(b"\x00\x05\x00\x05\x01\x00\x00\x00\x00"),
            lambda: (
                put(b"\x00\x0a\x00\x0c\x00\x0a"),
                grease_pair(4),
                put(b"\x11\xec\x00\x1d\x00\x17\x00\x18"),
            ),
            lambda: put(b"\x00\x0b\x00\x02\x01\x00"),
            lambda: put(
                b"\x00\x0d\x00\x12\x00\x10"
                b"\x04\x03\x08\x04\x04\x01\x05\x03\x08\x05\x05\x01\x08\x06\x06\x01"
            ),
            lambda: put(
                b"\x00\x10\x00\x0e\x00\x0c\x02\x68\x32\x08\x68\x74\x74\x70\x2f"
                b"\x31\x2e\x31"
            ),
            lambda: put(b"\x00\x12\x00\x00"),
            lambda: put(b"\x00\x17\x00\x00"),
            lambda: put(b"\x00\x1b\x00\x03\x02\x00\x02"),
            lambda: put(b"\x00\x23\x00\x00"),
            lambda: (
                put(b"\x00\x2b\x00\x07\x06"),
                grease_pair(6),
                put(b"\x03\x04\x03\x03"),
            ),
            lambda: put(b"\x00\x2d\x00\x02\x01\x01"),
            key_share,
            lambda: put(b"\x44\xcd\x00\x05\x00\x03\x02\x68\x32"),
            ech,
            lambda: put(b"\xff\x01\x00\x01\x00"),
        ]

        put(b"\x16\x03\x01")
        begin_scope()
        put(b"\x01\x00")
        begin_scope()
        put(b"\x03\x03")
        random_offset = len(data)
        put(b"\x00" * 32)
        put(b"\x20")
        put(session_id)
        put(
            b"\x00\x20"
            + bytes((grease[0], grease[0]))
            + b"\x13\x01\x13\x02\x13\x03\xc0\x2b\xc0\x2f\xc0\x2c\xc0\x30"
            b"\xcc\xa9\xcc\xa8\xc0\x13\xc0\x14\x00\x9c\x00\x9d\x00\x2f\x00\x35"
            b"\x01\x00"
        )
        begin_scope()
        grease_pair(2)
        put(b"\x00\x00")
        SYSTEM_RANDOM.shuffle(extensions)
        for extension in extensions:
            extension()
        grease_pair(3)
        put(b"\x00\x01\x00")
        padding()
        end_scope()
        end_scope()
        end_scope()

        digest = _hmac(self.secret, bytes(data))
        self.client_random = _xor_time(digest)
        data[random_offset : random_offset + 32] = self.client_random
        self.session_id = session_id
        return bytes(data)


def verify_server_hello(
    secret: bytes,
    client_random: bytes,
    server_hello: bytes,
    session_id: bytes | None = None,
) -> bool:
    """Verify the FakeTLS HMAC that only a real MTProxy can produce."""
    if len(server_hello) < DIGEST_POS + DIGEST_LEN:
        return False
    if server_hello[:3] != b"\x16\x03\x03" or server_hello[5:6] != b"\x02":
        return False
    if session_id is not None:
        if len(server_hello) < 44:
            return False
        session_len = server_hello[43]
        if server_hello[44 : 44 + session_len] != session_id:
            return False
    zeroed = bytearray(server_hello)
    zeroed[DIGEST_POS : DIGEST_POS + DIGEST_LEN] = b"\x00" * DIGEST_LEN
    expected = _hmac(secret, client_random + bytes(zeroed))
    return hmac.compare_digest(
        expected, server_hello[DIGEST_POS : DIGEST_POS + DIGEST_LEN]
    )


async def read_server_hello(
    reader: asyncio.StreamReader,
    limit: float,
) -> bytes:
    """Read TLS records up to the first application-data record."""
    records: list[bytes] = []
    loop = asyncio.get_running_loop()
    deadline = loop.time() + limit
    while len(records) < 8:
        remaining = deadline - loop.time()
        if remaining <= 0:
            break
        try:
            header = await asyncio.wait_for(reader.readexactly(5), remaining)
        except (TimeoutError, asyncio.IncompleteReadError):
            break
        length = int.from_bytes(header[3:5], "big")
        try:
            payload = await asyncio.wait_for(
                reader.readexactly(length), max(deadline - loop.time(), 0.01)
            )
        except (TimeoutError, asyncio.IncompleteReadError):
            break
        records.append(header + payload)
        if header[0] == 0x17:
            break
    return b"".join(records)


class FakeTLSStreamReader:
    """Strip TLS record framing from the proxy stream."""

    def __init__(self, upstream: asyncio.StreamReader) -> None:
        self.upstream = upstream
        self._buffer = b""

    async def read_server_hello(self, limit: float) -> bytes:
        """Consume the proxy handshake through its first data record."""
        return await read_server_hello(self.upstream, limit)

    async def _read_record(self) -> bytes:
        header = await self.upstream.readexactly(5)
        length = int.from_bytes(header[3:5], "big")
        return await self.upstream.readexactly(length)

    async def readexactly(self, size: int) -> bytes:
        while len(self._buffer) < size:
            self._buffer += await self._read_record()
        result, self._buffer = self._buffer[:size], self._buffer[size:]
        return result


class FakeTLSStreamWriter:
    """Wrap outgoing MTProto bytes into TLS application-data records."""

    def __init__(self, upstream: asyncio.StreamWriter) -> None:
        self.upstream = upstream
        self._first_packet = True

    def write(self, data: bytes) -> None:
        if self._first_packet:
            self.upstream.write(b"\x14\x03\x03\x00\x01\x01")
            self._first_packet = False
        for start in range(0, len(data), 16384 + 24):
            chunk = data[start : start + 16384 + 24]
            self.upstream.write(b"\x17\x03\x03" + len(chunk).to_bytes(2, "big"))
            self.upstream.write(chunk)

    async def drain(self) -> None:
        await self.upstream.drain()

    def close(self) -> None:
        self.upstream.close()

    async def wait_closed(self) -> None:
        await self.upstream.wait_closed()


class ConnectionTcpMTProxyFakeTLS(ConnectionTcpMTProxyRandomizedIntermediate):
    """Telethon MTProxy transport that speaks FakeTLS before MTProto."""

    def __init__(self, ip, port, dc_id, *, loggers, proxy=None, local_addr=None):
        self._hello = TDLibHello(proxy[2])
        proxy = (proxy[0], proxy[1], self._hello.secret.hex())
        super().__init__(
            ip, port, dc_id, loggers=loggers, proxy=proxy, local_addr=local_addr
        )
        self._secret = self._hello.secret

    async def _connect(self, timeout=None, ssl=None):  # noqa: ASYNC109
        self._reader, self._writer = await asyncio.wait_for(
            asyncio.open_connection(self._ip, self._port), timeout=timeout
        )
        self._writer.write(self._hello.build())
        await self._writer.drain()
        self._writer = FakeTLSStreamWriter(self._writer)
        self._reader = FakeTLSStreamReader(self._reader)
        server_hello = await self._reader.read_server_hello(timeout or 5.0)
        if not verify_server_hello(
            self._hello.secret,
            self._hello.client_random,
            server_hello,
            self._hello.session_id,
        ):
            msg = "FakeTLS server hello verification failed"
            raise ConnectionError(msg)
        self._codec = self.packet_codec(self)
        self._init_conn()
        await self._writer.drain()
