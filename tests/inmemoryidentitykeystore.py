from omemo_dr.ecc.curve import Curve
from omemo_dr.identitykey import IdentityKey
from omemo_dr.identitykeypair import IdentityKeyPair
from omemo_dr.util.keyhelper import KeyHelper


class InMemoryIdentityKeyStore:
    def __init__(self):
        self.trustedKeys = {}
        identityKeyPairKeys = Curve.generate_key_pair()
        self.identityKeyPair = IdentityKeyPair.new(
            IdentityKey(identityKeyPairKeys.get_public_key()),
            identityKeyPairKeys.get_private_key(),
        )
        self.localRegistrationId = KeyHelper.generate_registration_id()

    def get_identity_key_pair(self):
        return self.identityKeyPair

    def get_local_registration_id(self):
        return self.localRegistrationId

    def save_identity(self, recipientId, identityKey):
        self.trustedKeys[recipientId] = identityKey

    def is_trusted_identity(self, recipientId, identityKey):
        if recipientId not in self.trustedKeys:
            return True
        return self.trustedKeys[recipientId] == identityKey
