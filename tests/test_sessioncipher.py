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
        alice_session_record = SessionRecord()
        bob_session_record = SessionRecord()
        self.initialize_sessions_v3(
            alice_session_record.get_session_state(),
            bob_session_record.get_session_state(),
        )
        self.run_interaction(alice_session_record, bob_session_record)

    def run_interaction(self, alice_session_record, bob_session_record):
        alice_store = InMemoryStore()
        bob_store = InMemoryStore()

        alice_store.store_session(2, 1, alice_session_record)
        bob_store.store_session(3, 1, bob_session_record)

        alice_cipher = SessionCipher(alice_store, 2, 1)
        bob_cipher = SessionCipher(bob_store, 3, 1)

        alice_plaintext = "This is a plaintext message."
        message = alice_cipher.encrypt(alice_plaintext)
        bob_plaintext = bob_cipher.decrypt_msg(
            WhisperMessage.from_bytes(message.serialize())
        )

        bob_plaintext = bob_plaintext.decode()
        self.assertEqual(alice_plaintext, bob_plaintext)

        bob_reply = "This is a message from Bob."
        reply = bob_cipher.encrypt(bob_reply)
        received_reply = alice_cipher.decrypt_msg(
            WhisperMessage.from_bytes(reply.serialize())
        )
        received_reply = received_reply.decode()

        self.assertEqual(bob_reply, received_reply)

        alice_ciphertext_messages = []
        alice_plaintext_messages = []

        for i in range(0, 50):
            alice_plaintext_messages.append("смерть за смерть %s" % i)
            alice_ciphertext_messages.append(
                alice_cipher.encrypt("смерть за смерть %s" % i)
            )

        # shuffle(aliceCiphertextMessages)
        # shuffle(alicePlaintextMessages)

        for i in range(0, int(len(alice_ciphertext_messages) / 2)):
            received_plaintext = bob_cipher.decrypt_msg(
                WhisperMessage.from_bytes(alice_ciphertext_messages[i].serialize())
            )
            self.assertEqual(received_plaintext.decode(), alice_plaintext_messages[i])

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

    def initialize_sessions_v2(self, alice_session_state, bob_session_state):
        alice_identity_key_pair = Curve.generate_key_pair()
        alice_identity_key = IdentityKeyPair.new(
            IdentityKey(alice_identity_key_pair.get_public_key()),
            alice_identity_key_pair.get_private_key(),
        )
        alice_base_key = Curve.generate_key_pair()
        # aliceEphemeralKey = Curve.generateKeyPair()

        bob_identity_key_pair = Curve.generate_key_pair()
        bob_identity_key = IdentityKeyPair.new(
            IdentityKey(bob_identity_key_pair.get_public_key()),
            bob_identity_key_pair.get_private_key(),
        )
        bob_base_key = Curve.generate_key_pair()
        bob_ephemeral_key = bob_base_key

        alice_parameters = (
            AliceAxolotlParameters.new_builder()
            .set_our_identity_key(alice_identity_key)
            .set_our_base_key(alice_base_key)
            .set_their_identity_key(bob_identity_key.get_public_key())
            .set_their_signed_pre_key(bob_ephemeral_key.get_public_key())
            .set_their_ratchet_key(bob_ephemeral_key.get_public_key())
            .set_their_one_time_pre_key(None)
            .create()
        )

        bob_parameters = (
            BobAxolotlParameters.new_builder()
            .set_our_identity_key(bob_identity_key)
            .set_our_one_time_pre_key(None)
            .set_our_ratchet_key(bob_ephemeral_key)
            .set_our_signed_pre_key(bob_base_key)
            .set_their_base_key(alice_base_key.get_public_key())
            .set_their_identity_key(alice_identity_key.get_public_key())
            .create()
        )

        RatchetingSession.initialize_session_as_alice(
            alice_session_state, 2, alice_parameters
        )
        RatchetingSession.initialize_session_as_bob(
            bob_session_state, 2, bob_parameters
        )

    def initialize_sessions_v3(self, alice_session_state, bob_session_state):
        alice_identity_key_pair = Curve.generate_key_pair()
        alice_identity_key = IdentityKeyPair.new(
            IdentityKey(alice_identity_key_pair.get_public_key()),
            alice_identity_key_pair.get_private_key(),
        )
        alice_base_key = Curve.generate_key_pair()
        # aliceEphemeralKey = Curve.generate_key_pair()

        # alicePreKey = aliceBaseKey

        bob_identity_key_pair = Curve.generate_key_pair()
        bob_identity_key = IdentityKeyPair.new(
            IdentityKey(bob_identity_key_pair.get_public_key()),
            bob_identity_key_pair.get_private_key(),
        )
        bob_base_key = Curve.generate_key_pair()
        bob_ephemeral_key = bob_base_key

        # bobPreKey = Curve.generate_key_pair()

        alice_parameters = (
            AliceAxolotlParameters.new_builder()
            .set_our_base_key(alice_base_key)
            .set_our_identity_key(alice_identity_key)
            .set_their_one_time_pre_key(None)
            .set_their_ratchet_key(bob_ephemeral_key.get_public_key())
            .set_their_signed_pre_key(bob_base_key.get_public_key())
            .set_their_identity_key(bob_identity_key.get_public_key())
            .create()
        )

        bob_parameters = (
            BobAxolotlParameters.new_builder()
            .set_our_ratchet_key(bob_ephemeral_key)
            .set_our_signed_pre_key(bob_base_key)
            .set_our_one_time_pre_key(None)
            .set_our_identity_key(bob_identity_key)
            .set_their_identity_key(alice_identity_key.get_public_key())
            .set_their_base_key(alice_base_key.get_public_key())
            .create()
        )

        RatchetingSession.initialize_session_as_alice(
            alice_session_state, 3, alice_parameters
        )
        RatchetingSession.initialize_session_as_bob(
            bob_session_state, 3, bob_parameters
        )
