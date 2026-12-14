"""Defensive guards for Telethon's native cryptographic backend."""

from telethon.crypto import AES

from config import config


class TelegramCryptoGuard:
    """Reject malformed MTProto ciphertext before native AES processing."""

    _installed = False
    _decrypt_ige = AES.decrypt_ige

    @classmethod
    def install(cls) -> None:
        """Install the ciphertext size check once for all Telethon clients."""
        if cls._installed:
            return

        decrypt_ige = cls._decrypt_ige

        def guarded_decrypt_ige(cipher_text: bytes, key: bytes, iv: bytes) -> bytes:
            if len(cipher_text) % config.telegram.aes_block_size:
                message = config.messages.invalid_mtproto_ciphertext.format(
                    size=len(cipher_text)
                )
                raise ConnectionError(message)
            return decrypt_ige(cipher_text, key, iv)

        AES.decrypt_ige = staticmethod(guarded_decrypt_ige)
        cls._installed = True
