from __future__ import annotations

import hashlib
import hmac

from ..kdf.derivedmessagesecrets import DerivedMessageSecrets
from ..kdf.hkdf import HKDF
from ..kdf.messagekeys import MessageKeys


class ChainKey:
    MESSAGE_KEY_SEED = bytearray([0x01])
    CHAIN_KEY_SEED = bytearray([0x02])

    def __init__(self, kdf: HKDF, key: bytes, index: int) -> None:
        self.kdf = kdf
        self.key = key
        self.index = index

    def get_key(self) -> bytes:
        return self.key

    def get_index(self) -> int:
        return self.index

    def get_next_chain_key(self) -> ChainKey:
        nextKey = self.get_base_material(self.__class__.CHAIN_KEY_SEED)
        return ChainKey(self.kdf, nextKey, self.index + 1)

    def get_message_keys(self) -> MessageKeys:
        if self.kdf.sessionVersion <= 3:
            domain_separator = "WhisperMessageKeys"
        else:
            domain_separator = "OMEMO Message Key Material"

        inputKeyMaterial = self.get_base_material(self.__class__.MESSAGE_KEY_SEED)
        keyMaterialBytes = self.kdf.derive_secrets(
            inputKeyMaterial,
            bytearray(domain_separator.encode()),
            DerivedMessageSecrets.SIZE,
        )
        keyMaterial = DerivedMessageSecrets(keyMaterialBytes)
        return MessageKeys(
            keyMaterial.get_cipher_key(),
            keyMaterial.get_mac_key(),
            keyMaterial.get_iv(),
            self.index,
        )

    def get_base_material(self, seedBytes: bytes) -> bytes:
        mac = hmac.new(bytes(self.key), digestmod=hashlib.sha256)
        mac.update(bytes(seedBytes))
        return mac.digest()
