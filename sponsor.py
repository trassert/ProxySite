"""Automatic sponsor-channel detection for MTProto proxies.

Telegram tags proxies that promote a sponsor channel inside ``help.promoData``.
The data is only available to an authorized user account connected *through*
the proxy, so this module reuses the scraper session and probes each proxy.
"""

from __future__ import annotations

import asyncio
import contextlib
from dataclasses import dataclass
from pathlib import Path

from loguru import logger
from telethon import TelegramClient
from telethon.errors import AuthKeyNotFound, UnauthorizedError
from telethon.network.connection.tcpmtproxy import (
    ConnectionTcpMTProxyAbridged,
    ConnectionTcpMTProxyRandomizedIntermediate,
)
from telethon.sessions import MemorySession, SQLiteSession
from telethon.tl.functions.help import GetPromoDataRequest
from telethon.tl.types import PeerChannel

from config import config
from fake_tls import ConnectionTcpMTProxyFakeTLS
from security import BlockedHostError, resolve_public_host
from telegram_crypto import TelegramCryptoGuard


@dataclass(frozen=True)
class SponsorResult:
    """Sponsor state reported by Telegram for one proxy."""

    ok: bool
    title: str | None = None


class SponsorChecker:
    """Probe proxies for a sponsored channel using the user session."""

    _session_invalid = False

    @classmethod
    def available(cls) -> bool:
        """Return True when credentials and an authorized session exist."""
        return (
            bool(config.sponsor.enabled)
            and not cls._session_invalid
            and bool(config.telegram.api_id)
            and bool(config.telegram.api_hash)
            and cls._session_file().is_file()
        )

    @classmethod
    async def check(cls, server: str, port: int, secret: str) -> SponsorResult | None:
        """Return the sponsor state or ``None`` when it cannot be determined."""
        if not cls.available():
            return None
        try:
            hosts = await resolve_public_host(server)
        except BlockedHostError:
            return None
        try:
            async with asyncio.timeout(config.sponsor.timeout_seconds):
                return await cls._probe(hosts[0], port, secret)
        except Exception as exc:
            logger.debug(
                "Sponsor check failed for {address}: {error}",
                address=f"{server}:{port}",
                error=exc,
            )
            return None

    @classmethod
    async def _probe(cls, host: str, port: int, secret: str) -> SponsorResult | None:
        TelegramCryptoGuard.install()
        client = TelegramClient(
            cls._session(),
            config.telegram.api_id,
            config.telegram.api_hash,
            connection=cls._connection(secret),
            proxy=(host, port, secret),
            timeout=config.sponsor.timeout_seconds,
            request_retries=0,
            connection_retries=0,
            retry_delay=0,
            auto_reconnect=False,
            use_ipv6=False,
        )
        try:
            await client.connect()
            promo = await client(GetPromoDataRequest())
        except (AuthKeyNotFound, UnauthorizedError):
            cls._session_invalid = True
            logger.warning(
                "Sponsor detection stopped: the Telegram session is not authorized"
            )
            raise
        finally:
            with contextlib.suppress(Exception):
                await client.disconnect()

        peer = getattr(promo, "peer", None)
        ok = bool(getattr(promo, "proxy", False)) and peer is not None
        return SponsorResult(
            ok=ok, title=cls._channel_title(promo, peer) if ok else None
        )

    @classmethod
    def _session(cls) -> MemorySession:
        """Copy the authorized session into memory to avoid file locks."""
        source = SQLiteSession(str(cls._session_file()))
        if source.auth_key is None:
            msg = "Telegram session is not authorized"
            raise ValueError(msg)
        session = MemorySession()
        session.set_dc(source.dc_id, source.server_address, source.port)
        session.auth_key = source.auth_key
        return session

    @staticmethod
    def _connection(secret: str) -> type:
        if secret.startswith("ee"):
            return ConnectionTcpMTProxyFakeTLS
        if secret.startswith("dd"):
            return ConnectionTcpMTProxyRandomizedIntermediate
        return ConnectionTcpMTProxyAbridged

    @staticmethod
    def _channel_title(promo, peer) -> str | None:
        if not isinstance(peer, PeerChannel):
            return None
        for chat in getattr(promo, "chats", None) or []:
            if getattr(chat, "id", None) == peer.channel_id:
                return getattr(chat, "title", None)
        return None

    @staticmethod
    def _session_file() -> Path:
        return (
            Path(config.telegram.session_dir)
            / f"{config.telegram.session_name}.session"
        )
