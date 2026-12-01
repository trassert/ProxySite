"""Standalone script to generate a Telethon session file (.session).

Usage:
    uv run gensession.py
"""

import asyncio
from pathlib import Path

from loguru import logger
from telethon import TelegramClient

from config import config


async def main() -> None:
    api_id = config.telegram.api_id
    api_hash = config.telegram.api_hash
    session_dir = Path(config.telegram.session_dir)
    await asyncio.to_thread(session_dir.mkdir, parents=True, exist_ok=True)
    session_file = session_dir / f"{config.telegram.session_name}.session"

    if not api_id or not api_hash:
        logger.error("telegram.api_id and telegram.api_hash must be set in config.yml")
        return

    logger.info(
        "Connecting to Telegram with session file: {session_file}",
        session_file=session_file,
    )
    client = TelegramClient(
        str(session_file),
        api_id,
        api_hash,
        device_model="Bot",
        system_version="4.16.30-vxCUSTOM",
        lang_code="ru",
        system_lang_code="ru",
    )
    await client.start()
    me = await client.get_me()
    logger.info(
        "Successfully signed in as: {first_name} (@{username}, id: {id})",
        first_name=me.first_name,
        username=me.username,
        id=me.id,
    )
    logger.info("Session saved to {session_file}", session_file=session_file)


if __name__ == "__main__":
    asyncio.run(main())
