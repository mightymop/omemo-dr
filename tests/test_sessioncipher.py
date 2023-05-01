import unittest

from omemo_dr.ecc.curve import Curve
from omemo_dr.identitykey import IdentityKey
from omemo_dr.identitykeypair import IdentityKeyPair
from omemo_dr.protocol.whispermessage import WhisperMessage
from omemo_dr.ratchet.aliceaxolotlparameters import AliceAxolotlParameters
from omemo_dr.ratchet.bobaxolotlparamaters import BobAxolotlParameters
from omemo_dr.ratchet.ratchetingsession import RatchetingSession
from omemo_dr.sessioncipher import SessionCipher
from omemo_dr.state.sessionrecord import SessionRecord

from .inmemorystore import InMemoryStore


class SessionCipherTest(unittest.TestCase):
    def test_basic_session_v3(self):
        aliceSessionRecord = SessionRecord()
        bobSessionRecord = SessionRecord()
        self.initialize_sessions_v3(
            aliceSessionRecord.get_session_state(), bobSessionRecord.get_session_state()
        )
        self.run_interaction(aliceSessionRecord, bobSessionRecord)

    def run_interaction(self, aliceSessionRecord, bobSessionRecord):
        aliceStore = InMemoryStore()
        bobStore = InMemoryStore()

        aliceStore.store_session(2, 1, aliceSessionRecord)
        bobStore.store_session(3, 1, bobSessionRecord)

        aliceCipher = SessionCipher(aliceStore, 2, 1)
        bobCipher = SessionCipher(bobStore, 3, 1)

        alicePlaintext = "This is a plaintext message."
        message = aliceCipher.encrypt(alicePlaintext)
        bobPlaintext = bobCipher.decrypt_msg(
            WhisperMessage.from_bytes(message.serialize())
        )

        bobPlaintext = bobPlaintext.decode()
        self.assertEqual(alicePlaintext, bobPlaintext)

        bobReply = "This is a message from Bob."
        reply = bobCipher.encrypt(bobReply)
        receivedReply = aliceCipher.decrypt_msg(
            WhisperMessage.from_bytes(reply.serialize())
        )
        receivedReply = receivedReply.decode()

        self.assertEqual(bobReply, receivedReply)

        aliceCiphertextMessages = []
        alicePlaintextMessages = []

        for i in range(0, 50):
            alicePlaintextMessages.append("смерть за смерть %s" % i)
            aliceCiphertextMessages.append(
                aliceCipher.encrypt("смерть за смерть %s" % i)
            )

        # shuffle(aliceCiphertextMessages)
        # shuffle(alicePlaintextMessages)

        for i in range(0, int(len(aliceCiphertextMessages) / 2)):
            receivedPlaintext = bobCipher.decrypt_msg(
                WhisperMessage.from_bytes(aliceCiphertextMessages[i].serialize())
            )
            self.assertEqual(receivedPlaintext.decode(), alicePlaintextMessages[i])

        """

    List<CiphertextMessage> bobCiphertextMessages = new ArrayList<>();
    List<byte[]>            bobPlaintextMessages  = new ArrayList<>();

    for (int i=0;i<20;i++) {
      bobPlaintextMessages.add(("смерть за смерть " + i).getBytes());
      bobCiphertextMessages.add(bobCipher.encrypt(("смерть за смерть " + i).getBytes()));
    }

    seed = System.currentTimeMillis();

    Collections.shuffle(bobCiphertextMessages, new Random(seed));
    Collections.shuffle(bobPlaintextMessages, new Random(seed));

    for (int i=0;i<bobCiphertextMessages.size() / 2;i++) {
      byte[] receivedPlaintext = aliceCipher.decrypt(new WhisperMessage(bobCiphertextMessages.get(i).serialize()));
      assertTrue(Arrays.equals(receivedPlaintext, bobPlaintextMessages.get(i)));
    }

    for (int i=aliceCiphertextMessages.size()/2;i<aliceCiphertextMessages.size();i++) {
      byte[] receivedPlaintext = bobCipher.decrypt(new WhisperMessage(aliceCiphertextMessages.get(i).serialize()));
      assertTrue(Arrays.equals(receivedPlaintext, alicePlaintextMessages.get(i)));
    }

    for (int i=bobCiphertextMessages.size() / 2;i<bobCiphertextMessages.size();i++) {
      byte[] receivedPlaintext = aliceCipher.decrypt(new WhisperMessage(bobCiphertextMessages.get(i).serialize()));
      assertTrue(Arrays.equals(receivedPlaintext, bobPlaintextMessages.get(i)));
    }
        """

    def initialize_sessions_v2(self, aliceSessionState, bobSessionState):
        aliceIdentityKeyPair = Curve.generate_key_pair()
        aliceIdentityKey = IdentityKeyPair.new(
            IdentityKey(aliceIdentityKeyPair.get_public_key()),
            aliceIdentityKeyPair.get_private_key(),
        )
        aliceBaseKey = Curve.generate_key_pair()
        # aliceEphemeralKey = Curve.generateKeyPair()

        bobIdentityKeyPair = Curve.generate_key_pair()
        bobIdentityKey = IdentityKeyPair.new(
            IdentityKey(bobIdentityKeyPair.get_public_key()),
            bobIdentityKeyPair.get_private_key(),
        )
        bobBaseKey = Curve.generate_key_pair()
        bobEphemeralKey = bobBaseKey

        aliceParameters = (
            AliceAxolotlParameters.new_builder()
            .set_our_identity_key(aliceIdentityKey)
            .set_our_base_key(aliceBaseKey)
            .set_their_identity_key(bobIdentityKey.get_public_key())
            .set_their_signed_pre_key(bobEphemeralKey.get_public_key())
            .set_their_ratchet_key(bobEphemeralKey.get_public_key())
            .set_their_one_time_pre_key(None)
            .create()
        )

        bobParameters = (
            BobAxolotlParameters.new_builder()
            .set_our_identity_key(bobIdentityKey)
            .set_our_one_time_pre_key(None)
            .set_our_ratchet_key(bobEphemeralKey)
            .set_our_signed_pre_key(bobBaseKey)
            .set_their_base_key(aliceBaseKey.get_public_key())
            .set_their_identity_key(aliceIdentityKey.get_public_key())
            .create()
        )

        RatchetingSession.initialize_session_as_alice(
            aliceSessionState, 2, aliceParameters
        )
        RatchetingSession.initialize_session_as_bob(bobSessionState, 2, bobParameters)

    def initialize_sessions_v3(self, aliceSessionState, bobSessionState):
        aliceIdentityKeyPair = Curve.generate_key_pair()
        aliceIdentityKey = IdentityKeyPair.new(
            IdentityKey(aliceIdentityKeyPair.get_public_key()),
            aliceIdentityKeyPair.get_private_key(),
        )
        aliceBaseKey = Curve.generate_key_pair()
        # aliceEphemeralKey = Curve.generate_key_pair()

        # alicePreKey = aliceBaseKey

        bobIdentityKeyPair = Curve.generate_key_pair()
        bobIdentityKey = IdentityKeyPair.new(
            IdentityKey(bobIdentityKeyPair.get_public_key()),
            bobIdentityKeyPair.get_private_key(),
        )
        bobBaseKey = Curve.generate_key_pair()
        bobEphemeralKey = bobBaseKey

        # bobPreKey = Curve.generate_key_pair()

        aliceParameters = (
            AliceAxolotlParameters.new_builder()
            .set_our_base_key(aliceBaseKey)
            .set_our_identity_key(aliceIdentityKey)
            .set_their_one_time_pre_key(None)
            .set_their_ratchet_key(bobEphemeralKey.get_public_key())
            .set_their_signed_pre_key(bobBaseKey.get_public_key())
            .set_their_identity_key(bobIdentityKey.get_public_key())
            .create()
        )

        bobParameters = (
            BobAxolotlParameters.new_builder()
            .set_our_ratchet_key(bobEphemeralKey)
            .set_our_signed_pre_key(bobBaseKey)
            .set_our_one_time_pre_key(None)
            .set_our_identity_key(bobIdentityKey)
            .set_their_identity_key(aliceIdentityKey.get_public_key())
            .set_their_base_key(aliceBaseKey.get_public_key())
            .create()
        )

        RatchetingSession.initialize_session_as_alice(
            aliceSessionState, 3, aliceParameters
        )
        RatchetingSession.initialize_session_as_bob(bobSessionState, 3, bobParameters)
