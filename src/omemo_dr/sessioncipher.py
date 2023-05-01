from __future__ import annotations

from typing import Union

import logging

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.ciphers import Cipher
from cryptography.hazmat.primitives.ciphers import modes

from .ecc.curve import Curve
from .ecc.djbec import CurvePublicKey
from .exceptions import DuplicateMessageException
from .exceptions import InvalidMessageException
from .exceptions import NoSessionException
from .kdf.messagekeys import MessageKeys
from .protocol.prekeywhispermessage import PreKeyWhisperMessage
from .protocol.whispermessage import WhisperMessage
from .ratchet.chainkey import ChainKey
from .sessionbuilder import SessionBuilder
from .state.sessionrecord import SessionRecord
from .state.sessionstate import SessionState
from .state.store import Store

logger = logging.getLogger(__name__)


class SessionCipher:
    def __init__(self, store: Store, recipientId: str, deviceId: int) -> None:
        self._store = store
        self.recipientId = recipientId
        self.deviceId = deviceId
        self.sessionBuilder = SessionBuilder(
            store,
            recipientId,
            deviceId,
        )

    def encrypt(
        self, paddedMessage: Union[bytes, str]
    ) -> Union[WhisperMessage, PreKeyWhisperMessage]:
        if isinstance(paddedMessage, str):
            paddedMessage = paddedMessage.encode()

        paddedMessage = bytearray(paddedMessage)

        sessionRecord = self._store.load_session(self.recipientId, self.deviceId)
        sessionState = sessionRecord.get_session_state()
        chainKey = sessionState.get_sender_chain_key()
        messageKeys = chainKey.get_message_keys()
        senderEphemeral = sessionState.get_sender_ratchet_key()
        previousCounter = sessionState.get_previous_counter()
        sessionVersion = sessionState.get_session_version()

        ciphertextBody = self.get_ciphertext(sessionVersion, messageKeys, paddedMessage)

        ciphertextMessage = WhisperMessage.new(
            sessionVersion,
            messageKeys.get_mac_key(),
            senderEphemeral,
            chainKey.get_index(),
            previousCounter,
            ciphertextBody,
            sessionState.get_local_identity_key(),
            sessionState.get_remote_identity_key(),
        )

        if sessionState.has_unacknowledged_pre_key_message():
            items = sessionState.get_unacknowledged_pre_key_message_items()
            localRegistrationid = sessionState.get_local_registration_id()

            ciphertextMessage = PreKeyWhisperMessage.new(
                sessionVersion,
                localRegistrationid,
                items.get_pre_key_id(),
                items.get_signed_pre_key_id(),
                items.get_base_key(),
                sessionState.get_local_identity_key(),
                ciphertextMessage,
            )

        sessionState.set_sender_chain_key(chainKey.get_next_chain_key())
        self._store.store_session(self.recipientId, self.deviceId, sessionRecord)

        return ciphertextMessage

    def decrypt_msg(self, ciphertext: WhisperMessage) -> bytes:
        if not self._store.contains_session(self.recipientId, self.deviceId):
            raise NoSessionException(
                "No session for: %s, %s" % (self.recipientId, self.deviceId)
            )

        sessionRecord = self._store.load_session(self.recipientId, self.deviceId)
        plaintext = self.decrypt_with_session_record(sessionRecord, ciphertext)

        self._store.store_session(self.recipientId, self.deviceId, sessionRecord)

        return plaintext

    def decrypt_pkmsg(self, ciphertext: PreKeyWhisperMessage) -> bytes:
        sessionRecord = self._store.load_session(self.recipientId, self.deviceId)
        unsignedPreKeyId = self.sessionBuilder.process(sessionRecord, ciphertext)
        plaintext = self.decrypt_with_session_record(
            sessionRecord, ciphertext.get_whisper_message()
        )

        self._store.store_session(self.recipientId, self.deviceId, sessionRecord)

        if unsignedPreKeyId is not None:
            self._store.remove_pre_key(unsignedPreKeyId)

        return plaintext

    def decrypt_with_session_record(
        self, sessionRecord: SessionRecord, cipherText: WhisperMessage
    ) -> bytes:
        previousStates = sessionRecord.get_previous_session_states()
        exceptions: list[Exception] = []
        try:
            sessionState = SessionState(sessionRecord.get_session_state())
            plaintext = self.decrypt_with_session_state(sessionState, cipherText)
            sessionRecord.set_state(sessionState)
            return plaintext
        except InvalidMessageException as e:
            exceptions.append(e)

        for i in range(0, len(previousStates)):
            previousState = previousStates[i]
            try:
                promotedState = SessionState(previousState)
                plaintext = self.decrypt_with_session_state(promotedState, cipherText)
                previousStates.pop(i)
                sessionRecord.promote_state(promotedState)
                return plaintext
            except InvalidMessageException as e:
                exceptions.append(e)

        raise InvalidMessageException("No valid sessions", exceptions)

    def decrypt_with_session_state(
        self, sessionState: SessionState, ciphertextMessage: WhisperMessage
    ) -> bytes:
        if not sessionState.has_sender_chain():
            raise InvalidMessageException("Uninitialized session!")

        messageVersion = ciphertextMessage.get_message_version()
        if messageVersion != sessionState.get_session_version():
            raise InvalidMessageException(
                "Message version %s, but session version %s"
                % (
                    ciphertextMessage.get_message_version,
                    sessionState.get_session_version(),
                )
            )

        theirEphemeral = ciphertextMessage.get_sender_ratchet_key()
        counter = ciphertextMessage.get_counter()
        chainKey = self.get_or_create_chain_key(sessionState, theirEphemeral)
        messageKeys = self.get_or_create_message_keys(
            sessionState, theirEphemeral, chainKey, counter
        )

        ciphertextMessage.verify_mac(
            sessionState.get_remote_identity_key(),
            sessionState.get_local_identity_key(),
            messageKeys.get_mac_key(),
        )

        plaintext = self.get_plaintext(
            messageVersion, messageKeys, ciphertextMessage.get_body()
        )
        sessionState.clear_unacknowledged_pre_key_message()

        return plaintext

    def get_or_create_chain_key(
        self, sessionState: SessionState, ECPublickKey_theirEphemeral: CurvePublicKey
    ) -> ChainKey:
        theirEphemeral = ECPublickKey_theirEphemeral
        if sessionState.has_receiver_chain(theirEphemeral):
            return sessionState.get_receiver_chain_key(theirEphemeral)
        else:
            rootKey = sessionState.get_root_key()
            ourEphemeral = sessionState.get_sender_ratchet_key_pair()
            receiverChain = rootKey.create_chain(theirEphemeral, ourEphemeral)
            ourNewEphemeral = Curve.generate_key_pair()
            senderChain = receiverChain[0].create_chain(theirEphemeral, ourNewEphemeral)

            sessionState.set_root_key(senderChain[0])
            sessionState.add_receiver_chain(theirEphemeral, receiverChain[1])
            sessionState.set_previous_counter(
                max(sessionState.get_sender_chain_key().get_index() - 1, 0)
            )
            sessionState.set_sender_chain(ourNewEphemeral, senderChain[1])
            return receiverChain[1]

    def get_or_create_message_keys(
        self,
        sessionState: SessionState,
        ECPublicKey_theirEphemeral: CurvePublicKey,
        chainKey: ChainKey,
        counter: int,
    ) -> MessageKeys:
        theirEphemeral = ECPublicKey_theirEphemeral
        if chainKey.get_index() > counter:
            if sessionState.has_message_keys(theirEphemeral, counter):
                return sessionState.remove_message_keys(theirEphemeral, counter)
            else:
                raise DuplicateMessageException(
                    "Received message with old counter: %s, %s"
                    % (chainKey.get_index(), counter)
                )

        if counter - chainKey.get_index() > 2000:
            raise InvalidMessageException("Over 2000 messages into the future!")

        while chainKey.get_index() < counter:
            messageKeys = chainKey.get_message_keys()
            sessionState.set_message_keys(theirEphemeral, messageKeys)
            chainKey = chainKey.get_next_chain_key()

        sessionState.set_receiver_chain_key(
            theirEphemeral, chainKey.get_next_chain_key()
        )
        return chainKey.get_message_keys()

    def get_ciphertext(
        self, version: int, messageKeys: MessageKeys, plainText: bytearray
    ) -> bytes:
        cipher = AESCipher(messageKeys.get_cipher_key(), messageKeys.get_iv())
        return cipher.encrypt(bytes(plainText))

    def get_plaintext(
        self, version: int, messageKeys: MessageKeys, cipherText: bytes
    ) -> bytes:
        cipher = AESCipher(messageKeys.get_cipher_key(), messageKeys.get_iv())
        return cipher.decrypt(cipherText)


class AESCipher:
    def __init__(self, key: bytes, iv: bytes) -> None:
        self.key = key
        self.iv = iv
        self.cipher = Cipher(
            algorithms.AES(key), modes.CBC(iv), backend=default_backend()
        )

    def unpad(self, data: bytes) -> bytes:
        unpadLength = data[-1]
        if isinstance(unpadLength, int):  # pyright: ignore
            cmp = bytes([data[-unpadLength]] * unpadLength)
        else:
            raise AssertionError("unpadLength is not integer")
            # unpadLength = ord(unpadLength)
            # cmp = data[-unpadLength] * unpadLength
        if data[-unpadLength:] != cmp:
            raise ValueError("Data not properly padded \n %s" % data)

        return data[0:-unpadLength]

    def pad(self, s: bytes) -> bytes:
        return s + ((16 - len(s) % 16) * chr(16 - len(s) % 16)).encode()

    def encrypt(self, raw: bytes) -> bytes:
        rawPadded = self.pad(raw)
        encryptor = self.cipher.encryptor()
        try:
            return encryptor.update(rawPadded) + encryptor.finalize()
        except ValueError:
            raise

    def decrypt(self, enc: bytes) -> bytes:
        decryptor = self.cipher.decryptor()
        return self.unpad(decryptor.update(enc) + decryptor.finalize())
