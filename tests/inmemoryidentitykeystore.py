from omemo_dr.ecc.curve import Curve
from omemo_dr.identitykey import IdentityKey
from omemo_dr.identitykeypair import IdentityKeyPair
from omemo_dr.util.keyhelper import KeyHelper


class InMemoryIdentityKeyStore:
    def __init__(self):
        self.trusted_keys = {}
        identity_key_pair_keys = Curve.generate_key_pair()
        self.identity_key_pair = IdentityKeyPair.new(
            IdentityKey(identity_key_pair_keys.get_public_key()),
            identity_key_pair_keys.get_private_key(),
        )
        self.local_registration_id = KeyHelper.generate_registration_id()

    def get_identity_key_pair(self):
        return self.identity_key_pair

    def get_local_registration_id(self):
        return self.local_registration_id

    def save_identity(self, recipient_id, identity_key):
        self.trusted_keys[recipient_id] = identity_key

    def is_trusted_identity(self, recipient_id, identity_key):
        if recipient_id not in self.trusted_keys:
            return True
        return self.trusted_keys[recipient_id] == identity_key
