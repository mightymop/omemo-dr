from __future__ import annotations

from typing import Optional

import logging

from omemo_dr.state.store import Store

from .ecc.curve import Curve
from .exceptions import InvalidKeyException
from .exceptions import UntrustedIdentityException
from .protocol.prekeywhispermessage import PreKeyWhisperMessage
from .ratchet.aliceaxolotlparameters import AliceAxolotlParameters
from .ratchet.bobaxolotlparamaters import BobAxolotlParameters
from .ratchet.ratchetingsession import RatchetingSession
from .state.prekeybundle import PreKeyBundle
from .state.sessionrecord import SessionRecord
from .util.medium import Medium

logger = logging.getLogger(__name__)


class SessionBuilder:
    def __init__(
        self,
        store: Store,
        recipientId: str,
        deviceId: int,
    ) -> None:
        self._store = store
        self.recipientId = recipientId
        self.deviceId = deviceId

    def process(
        self, sessionRecord: SessionRecord, message: PreKeyWhisperMessage
    ) -> Optional[int]:
        messageVersion = message.get_message_version()
        theirIdentityKey = message.get_identity_key()

        unsignedPreKeyId = None

        if not self._store.is_trusted_identity(self.recipientId, theirIdentityKey):
            raise UntrustedIdentityException(self.recipientId, theirIdentityKey)

        if messageVersion in (3, 4):
            unsignedPreKeyId = self.process_message(sessionRecord, message)
        else:
            raise AssertionError("Unknown version %s" % messageVersion)

        self._store.save_identity(self.recipientId, theirIdentityKey)

        return unsignedPreKeyId

    def process_message(
        self, sessionRecord: SessionRecord, message: PreKeyWhisperMessage
    ) -> Optional[int]:
        if sessionRecord.has_session_state(
            message.get_message_version(), message.get_base_key().serialize()
        ):
            logger.warn(
                "We've already setupgetMessageVersion a "
                "session for this V3 message, letting bundled "
                "message fall through..."
            )
            return None

        ourSignedPreKey = self._store.load_signed_pre_key(
            message.get_signed_pre_key_id()
        )
        ourSignedPreKeyPair = ourSignedPreKey.get_key_pair()

        our_one_time_prekey = None
        if message.get_pre_key_id() is not None:
            our_one_time_prekey = self._store.load_pre_key(
                message.get_pre_key_id()
            ).get_key_pair()

        parameters = BobAxolotlParameters(
            self._store.get_identity_key_pair(),
            ourSignedPreKeyPair,
            ourSignedPreKeyPair,
            our_one_time_prekey,
            message.get_identity_key(),
            message.get_base_key(),
        )

        if not sessionRecord.is_fresh():
            sessionRecord.archive_current_state()

        RatchetingSession.initialize_session_as_bob(
            sessionRecord.get_session_state(), message.get_message_version(), parameters
        )
        sessionRecord.get_session_state().set_local_registration_id(
            self._store.get_local_registration_id()
        )
        sessionRecord.get_session_state().set_remote_registration_id(
            message.get_registration_id()
        )
        sessionRecord.get_session_state().set_alice_base_key(
            message.get_base_key().serialize()
        )

        if (
            message.get_pre_key_id() is not None
            and message.get_pre_key_id() != Medium.MAX_VALUE
        ):
            return message.get_pre_key_id()
        else:
            return None

    def process_pre_key_bundle(self, preKey: PreKeyBundle) -> None:
        if not self._store.is_trusted_identity(
            self.recipientId, preKey.get_identity_key()
        ):
            raise UntrustedIdentityException(
                self.recipientId, preKey.get_identity_key()
            )

        if preKey.get_signed_pre_key() is not None and not Curve.verify_signature(
            preKey.get_identity_key().get_public_key(),
            preKey.get_signed_pre_key().serialize(),
            preKey.get_signed_pre_key_signature(),
        ):
            raise InvalidKeyException("Invalid signature on device key!")

        if preKey.get_signed_pre_key() is None and preKey.get_pre_key() is None:
            raise InvalidKeyException("Both signed and unsigned prekeys are absent!")

        sessionRecord = self._store.load_session(self.recipientId, self.deviceId)
        ourBaseKey = Curve.generate_key_pair()
        theirSignedPreKey = preKey.get_signed_pre_key()
        theirOneTimePreKey = preKey.get_pre_key()
        theirOneTimePreKeyId = preKey.get_pre_key_id()

        parameters = AliceAxolotlParameters(
            self._store.get_identity_key_pair(),
            ourBaseKey,
            preKey.get_identity_key(),
            theirSignedPreKey,
            theirSignedPreKey,
            theirOneTimePreKey,
        )

        if not sessionRecord.is_fresh():
            sessionRecord.archive_current_state()

        RatchetingSession.initialize_session_as_alice(
            sessionRecord.get_session_state(), preKey.get_session_version(), parameters
        )

        sessionRecord.get_session_state().set_unacknowledged_pre_key_message(
            theirOneTimePreKeyId,
            preKey.get_signed_pre_key_id(),
            ourBaseKey.get_public_key(),
        )
        sessionRecord.get_session_state().set_local_registration_id(
            self._store.get_local_registration_id()
        )
        sessionRecord.get_session_state().set_remote_registration_id(
            preKey.get_registration_id()
        )
        sessionRecord.get_session_state().set_alice_base_key(
            ourBaseKey.get_public_key().serialize()
        )
        self._store.store_session(self.recipientId, self.deviceId, sessionRecord)
        self._store.save_identity(self.recipientId, preKey.get_identity_key())
