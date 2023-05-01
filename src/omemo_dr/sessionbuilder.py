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
        self.recipient_id = recipientId
        self.deviceId = deviceId

    def process(
        self, session_record: SessionRecord, message: PreKeyWhisperMessage
    ) -> Optional[int]:
        message_version = message.get_message_version()
        their_identity_key = message.get_identity_key()

        unsigned_pre_key_id = None

        if not self._store.is_trusted_identity(self.recipient_id, their_identity_key):
            raise UntrustedIdentityException(self.recipient_id, their_identity_key)

        if message_version in (3, 4):
            unsigned_pre_key_id = self.process_message(session_record, message)
        else:
            raise AssertionError("Unknown version %s" % message_version)

        self._store.save_identity(self.recipient_id, their_identity_key)

        return unsigned_pre_key_id

    def process_message(
        self, session_record: SessionRecord, message: PreKeyWhisperMessage
    ) -> Optional[int]:
        if session_record.has_session_state(
            message.get_message_version(), message.get_base_key().serialize()
        ):
            logger.warn(
                "We've already setupgetMessageVersion a "
                "session for this V3 message, letting bundled "
                "message fall through..."
            )
            return None

        our_signed_pre_key = self._store.load_signed_pre_key(
            message.get_signed_pre_key_id()
        )
        our_signed_pre_key_pair = our_signed_pre_key.get_key_pair()

        our_one_time_prekey = None
        if message.get_pre_key_id() is not None:
            our_one_time_prekey = self._store.load_pre_key(
                message.get_pre_key_id()
            ).get_key_pair()

        parameters = BobAxolotlParameters(
            self._store.get_identity_key_pair(),
            our_signed_pre_key_pair,
            our_signed_pre_key_pair,
            our_one_time_prekey,
            message.get_identity_key(),
            message.get_base_key(),
        )

        if not session_record.is_fresh():
            session_record.archive_current_state()

        RatchetingSession.initialize_session_as_bob(
            session_record.get_session_state(),
            message.get_message_version(),
            parameters,
        )
        session_record.get_session_state().set_local_registration_id(
            self._store.get_local_registration_id()
        )
        session_record.get_session_state().set_remote_registration_id(
            message.get_registration_id()
        )
        session_record.get_session_state().set_alice_base_key(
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
            self.recipient_id, preKey.get_identity_key()
        ):
            raise UntrustedIdentityException(
                self.recipient_id, preKey.get_identity_key()
            )

        if preKey.get_signed_pre_key() is not None and not Curve.verify_signature(
            preKey.get_identity_key().get_public_key(),
            preKey.get_signed_pre_key().serialize(),
            preKey.get_signed_pre_key_signature(),
        ):
            raise InvalidKeyException("Invalid signature on device key!")

        if preKey.get_signed_pre_key() is None and preKey.get_pre_key() is None:
            raise InvalidKeyException("Both signed and unsigned prekeys are absent!")

        session_record = self._store.load_session(self.recipient_id, self.deviceId)
        our_base_key = Curve.generate_key_pair()
        their_signed_pre_key = preKey.get_signed_pre_key()
        their_one_time_pre_key = preKey.get_pre_key()
        their_one_time_pre_key_id = preKey.get_pre_key_id()

        parameters = AliceAxolotlParameters(
            self._store.get_identity_key_pair(),
            our_base_key,
            preKey.get_identity_key(),
            their_signed_pre_key,
            their_signed_pre_key,
            their_one_time_pre_key,
        )

        if not session_record.is_fresh():
            session_record.archive_current_state()

        RatchetingSession.initialize_session_as_alice(
            session_record.get_session_state(), preKey.get_session_version(), parameters
        )

        session_record.get_session_state().set_unacknowledged_pre_key_message(
            their_one_time_pre_key_id,
            preKey.get_signed_pre_key_id(),
            our_base_key.get_public_key(),
        )
        session_record.get_session_state().set_local_registration_id(
            self._store.get_local_registration_id()
        )
        session_record.get_session_state().set_remote_registration_id(
            preKey.get_registration_id()
        )
        session_record.get_session_state().set_alice_base_key(
            our_base_key.get_public_key().serialize()
        )
        self._store.store_session(self.recipient_id, self.deviceId, session_record)
        self._store.save_identity(self.recipient_id, preKey.get_identity_key())
