import time
import unittest

from omemo_dr.ecc.curve import Curve
from omemo_dr.exceptions import InvalidKeyException
from omemo_dr.protocol.ciphertextmessage import CiphertextMessage
from omemo_dr.protocol.prekeywhispermessage import PreKeyWhisperMessage
from omemo_dr.protocol.whispermessage import WhisperMessage
from omemo_dr.sessionbuilder import SessionBuilder
from omemo_dr.sessioncipher import SessionCipher
from omemo_dr.state.prekeybundle import PreKeyBundle
from omemo_dr.state.prekeyrecord import PreKeyRecord
from omemo_dr.state.signedprekeyrecord import SignedPreKeyRecord

from .inmemoryidentitykeystore import InMemoryIdentityKeyStore
from .inmemorystore import InMemoryStore


class SessionBuilderTest(unittest.TestCase):
    ALICE_RECIPIENT_ID = 5
    BOB_RECIPIENT_ID = 2

    def test_basic_pre_key_v3(self):
        aliceStore = InMemoryStore()
        aliceSessionBuilder = SessionBuilder(
            aliceStore,
            self.__class__.BOB_RECIPIENT_ID,
            1,
        )

        bobStore = InMemoryStore()
        bobPreKeyPair = Curve.generate_key_pair()
        bobSignedPreKeyPair = Curve.generate_key_pair()
        bobSignedPreKeySignature = Curve.calculate_signature(
            bobStore.get_identity_key_pair().get_private_key(),
            bobSignedPreKeyPair.get_public_key().serialize(),
        )

        bobPreKey = PreKeyBundle(
            bobStore.get_local_registration_id(),
            1,
            31337,
            bobPreKeyPair.get_public_key(),
            22,
            bobSignedPreKeyPair.get_public_key(),
            bobSignedPreKeySignature,
            bobStore.get_identity_key_pair().get_public_key(),
        )

        aliceSessionBuilder.process_pre_key_bundle(bobPreKey)
        self.assertTrue(aliceStore.contains_session(self.__class__.BOB_RECIPIENT_ID, 1))
        self.assertTrue(
            aliceStore.load_session(self.__class__.BOB_RECIPIENT_ID, 1)
            .get_session_state()
            .get_session_version()
            == 3
        )

        originalMessage = "L'homme est condamné à être libre"
        aliceSessionCipher = SessionCipher(
            aliceStore,
            self.__class__.BOB_RECIPIENT_ID,
            1,
        )
        outgoingMessage = aliceSessionCipher.encrypt(originalMessage)

        self.assertTrue(outgoingMessage.get_type() == CiphertextMessage.PREKEY_TYPE)

        incomingMessage = PreKeyWhisperMessage.from_bytes(outgoingMessage.serialize())
        bobStore.store_pre_key(
            31337, PreKeyRecord.new(bobPreKey.get_pre_key_id(), bobPreKeyPair)
        )
        bobStore.store_signed_pre_key(
            22,
            SignedPreKeyRecord.new(
                22,
                int(time.time() * 1000),
                bobSignedPreKeyPair,
                bobSignedPreKeySignature,
            ),
        )

        bobSessionCipher = SessionCipher(bobStore, self.__class__.ALICE_RECIPIENT_ID, 1)

        plaintext = bobSessionCipher.decrypt_pkmsg(incomingMessage)
        plaintext = plaintext.decode()
        self.assertEqual(originalMessage, plaintext)
        # @@TODO: in callback assertion
        # self.assertFalse(bobStore.contains_session(self.__class__.ALICE_RECIPIENT_ID, 1))

        self.assertTrue(bobStore.contains_session(self.__class__.ALICE_RECIPIENT_ID, 1))

        self.assertTrue(
            bobStore.load_session(self.__class__.ALICE_RECIPIENT_ID, 1)
            .get_session_state()
            .get_session_version()
            == 3
        )
        self.assertTrue(
            bobStore.load_session(self.__class__.ALICE_RECIPIENT_ID, 1)
            .get_session_state()
            .get_alice_base_key()
            is not None
        )
        self.assertEqual(originalMessage, plaintext)

        bobOutgoingMessage = bobSessionCipher.encrypt(originalMessage)
        self.assertTrue(bobOutgoingMessage.get_type() == CiphertextMessage.WHISPER_TYPE)

        alicePlaintext = aliceSessionCipher.decrypt_msg(
            WhisperMessage.from_bytes(bobOutgoingMessage.serialize())
        )
        alicePlaintext = alicePlaintext.decode()
        self.assertEqual(alicePlaintext, originalMessage)

        self.run_interaction(aliceStore, bobStore)

        aliceStore = InMemoryStore()
        aliceSessionBuilder = SessionBuilder(
            aliceStore,
            self.__class__.BOB_RECIPIENT_ID,
            1,
        )
        aliceSessionCipher = SessionCipher(
            aliceStore,
            self.__class__.BOB_RECIPIENT_ID,
            1,
        )

        bobPreKeyPair = Curve.generate_key_pair()
        bobSignedPreKeyPair = Curve.generate_key_pair()
        bobSignedPreKeySignature = Curve.calculate_signature(
            bobStore.get_identity_key_pair().get_private_key(),
            bobSignedPreKeyPair.get_public_key().serialize(),
        )
        bobPreKey = PreKeyBundle(
            bobStore.get_local_registration_id(),
            1,
            31338,
            bobPreKeyPair.get_public_key(),
            23,
            bobSignedPreKeyPair.get_public_key(),
            bobSignedPreKeySignature,
            bobStore.get_identity_key_pair().get_public_key(),
        )

        bobStore.store_pre_key(
            31338, PreKeyRecord.new(bobPreKey.get_pre_key_id(), bobPreKeyPair)
        )
        bobStore.store_signed_pre_key(
            23,
            SignedPreKeyRecord.new(
                23,
                int(time.time() * 1000),
                bobSignedPreKeyPair,
                bobSignedPreKeySignature,
            ),
        )
        aliceSessionBuilder.process_pre_key_bundle(bobPreKey)

        outgoingMessage = aliceSessionCipher.encrypt(originalMessage)

        try:
            plaintext = bobSessionCipher.decrypt_pkmsg(
                PreKeyWhisperMessage.from_bytes(outgoingMessage)
            )
            raise AssertionError("shouldn't be trusted!")
        except Exception:
            bobStore.save_identity(
                self.__class__.ALICE_RECIPIENT_ID,
                PreKeyWhisperMessage.from_bytes(
                    outgoingMessage.serialize()
                ).get_identity_key(),
            )

        plaintext = bobSessionCipher.decrypt_pkmsg(
            PreKeyWhisperMessage.from_bytes(outgoingMessage.serialize())
        )
        plaintext = plaintext.decode()
        self.assertEqual(plaintext, originalMessage)

        bobPreKey = PreKeyBundle(
            bobStore.get_local_registration_id(),
            1,
            31337,
            Curve.generate_key_pair().get_public_key(),
            23,
            bobSignedPreKeyPair.get_public_key(),
            bobSignedPreKeySignature,
            aliceStore.get_identity_key_pair().get_public_key(),
        )
        try:
            aliceSessionBuilder.process(bobPreKey)
            raise AssertionError("shouldn't be trusted!")
        except Exception:
            # good
            pass

    def test_bad_signed_pre_key_signature(self):
        aliceStore = InMemoryStore()
        aliceSessionBuilder = SessionBuilder(
            aliceStore,
            self.__class__.BOB_RECIPIENT_ID,
            1,
        )

        bobIdentityKeyStore = InMemoryIdentityKeyStore()

        bobPreKeyPair = Curve.generate_key_pair()
        bobSignedPreKeyPair = Curve.generate_key_pair()
        bobSignedPreKeySignature = Curve.calculate_signature(
            bobIdentityKeyStore.get_identity_key_pair().get_private_key(),
            bobSignedPreKeyPair.get_public_key().serialize(),
        )

        for i in range(0, len(bobSignedPreKeySignature) * 8):
            modifiedSignature = bytearray(bobSignedPreKeySignature[:])
            modifiedSignature[int(i / 8)] ^= 0x01 << (i % 8)

            bobPreKey = PreKeyBundle(
                bobIdentityKeyStore.get_local_registration_id(),
                1,
                31337,
                bobPreKeyPair.get_public_key(),
                22,
                bobSignedPreKeyPair.get_public_key(),
                bytes(modifiedSignature),
                bobIdentityKeyStore.get_identity_key_pair().get_public_key(),
            )

            with self.assertRaises(InvalidKeyException):
                aliceSessionBuilder.process_pre_key_bundle(bobPreKey)

        bobPreKey = PreKeyBundle(
            bobIdentityKeyStore.get_local_registration_id(),
            1,
            31337,
            bobPreKeyPair.get_public_key(),
            22,
            bobSignedPreKeyPair.get_public_key(),
            bobSignedPreKeySignature,
            bobIdentityKeyStore.get_identity_key_pair().get_public_key(),
        )

        aliceSessionBuilder.process_pre_key_bundle(bobPreKey)

    def run_interaction(self, aliceStore, bobStore):
        """
        :type aliceStore: AxolotlStore
        :type  bobStore: AxolotlStore
        """
        aliceSessionCipher = SessionCipher(
            aliceStore,
            self.__class__.BOB_RECIPIENT_ID,
            1,
        )
        bobSessionCipher = SessionCipher(bobStore, self.__class__.ALICE_RECIPIENT_ID, 1)

        originalMessage = "smert ze smert"
        aliceMessage = aliceSessionCipher.encrypt(originalMessage)

        self.assertTrue(aliceMessage.get_type() == CiphertextMessage.WHISPER_TYPE)

        plaintext = bobSessionCipher.decrypt_msg(
            WhisperMessage.from_bytes(aliceMessage.serialize())
        )
        plaintext = plaintext.decode()
        self.assertEqual(plaintext, originalMessage)

        bobMessage = bobSessionCipher.encrypt(originalMessage)

        self.assertTrue(bobMessage.get_type() == CiphertextMessage.WHISPER_TYPE)

        plaintext = aliceSessionCipher.decrypt_msg(
            WhisperMessage.from_bytes(bobMessage.serialize())
        )
        plaintext = plaintext.decode()
        self.assertEqual(plaintext, originalMessage)

        for i in range(0, 10):
            loopingMessage = (
                "What do we mean by saying that existence precedes essence? "
                "We mean that man first of all exists, encounters himself, "
                "surges up in the world--and defines himself aftward. %s" % i
            )
            aliceLoopingMessage = aliceSessionCipher.encrypt(loopingMessage)
            loopingPlaintext = bobSessionCipher.decrypt_msg(
                WhisperMessage.from_bytes(aliceLoopingMessage.serialize())
            )
            loopingPlaintext = loopingPlaintext.decode()
            self.assertEqual(loopingPlaintext, loopingMessage)

        for i in range(0, 10):
            loopingMessage = (
                "What do we mean by saying that existence precedes essence? "
                "We mean that man first of all exists, encounters himself, "
                "surges up in the world--and defines himself aftward. %s" % i
            )
            bobLoopingMessage = bobSessionCipher.encrypt(loopingMessage)

            loopingPlaintext = aliceSessionCipher.decrypt_msg(
                WhisperMessage.from_bytes(bobLoopingMessage.serialize())
            )
            loopingPlaintext = loopingPlaintext.decode()
            self.assertEqual(loopingPlaintext, loopingMessage)

        aliceOutOfOrderMessages = []

        for i in range(0, 10):
            loopingMessage = (
                "What do we mean by saying that existence precedes essence? "
                "We mean that man first of all exists, encounters himself, "
                "surges up in the world--and defines himself aftward. %s" % i
            )
            aliceLoopingMessage = aliceSessionCipher.encrypt(loopingMessage)
            aliceOutOfOrderMessages.append((loopingMessage, aliceLoopingMessage))

        for i in range(0, 10):
            loopingMessage = (
                "What do we mean by saying that existence precedes essence? "
                "We mean that man first of all exists, encounters himself, "
                "surges up in the world--and defines himself aftward. %s" % i
            )
            aliceLoopingMessage = aliceSessionCipher.encrypt(loopingMessage)
            loopingPlaintext = bobSessionCipher.decrypt_msg(
                WhisperMessage.from_bytes(aliceLoopingMessage.serialize())
            )
            loopingPlaintext = loopingPlaintext.decode()
            self.assertEqual(loopingPlaintext, loopingMessage)

        for i in range(0, 10):
            loopingMessage = "You can only desire based on what you know: %s" % i
            bobLoopingMessage = bobSessionCipher.encrypt(loopingMessage)

            loopingPlaintext = aliceSessionCipher.decrypt_msg(
                WhisperMessage.from_bytes(bobLoopingMessage.serialize())
            )
            loopingPlaintext = loopingPlaintext.decode()
            self.assertEqual(loopingPlaintext, loopingMessage)

        for aliceOutOfOrderMessage in aliceOutOfOrderMessages:
            outOfOrderPlaintext = bobSessionCipher.decrypt_msg(
                WhisperMessage.from_bytes(aliceOutOfOrderMessage[1].serialize())
            )
            outOfOrderPlaintext = outOfOrderPlaintext.decode()
            self.assertEqual(outOfOrderPlaintext, aliceOutOfOrderMessage[0])
