from __future__ import annotations

from omemo_dr.state.store import Store

from .inmemoryidentitykeystore import InMemoryIdentityKeyStore
from .inmemoryprekeystore import InMemoryPreKeyStore
from .inmemorysessionstore import InMemorySessionStore
from .inmemorysignedprekeystore import InMemorySignedPreKeyStore


class InMemoryStore(Store):
    def __init__(self):
        self.identityKeyStore = InMemoryIdentityKeyStore()
        self.preKeyStore = InMemoryPreKeyStore()
        self.signedPreKeyStore = InMemorySignedPreKeyStore()
        self.sessionStore = InMemorySessionStore()

    def get_identity_key_pair(self):
        return self.identityKeyStore.get_identity_key_pair()

    def get_local_registration_id(self):
        return self.identityKeyStore.get_local_registration_id()

    def save_identity(self, recipientId, identityKey):
        self.identityKeyStore.save_identity(recipientId, identityKey)

    def is_trusted_identity(self, recipientId, identityKey):
        return self.identityKeyStore.is_trusted_identity(recipientId, identityKey)

    def load_pre_key(self, preKeyId):
        return self.preKeyStore.load_pre_key(preKeyId)

    def store_pre_key(self, preKeyId, preKeyRecord):
        self.preKeyStore.store_pre_key(preKeyId, preKeyRecord)

    def contains_pre_key(self, preKeyId):
        return self.preKeyStore.contains_pre_key(preKeyId)

    def remove_pre_key(self, preKeyId):
        self.preKeyStore.remove_pre_key(preKeyId)

    def load_session(self, recipientId, deviceId):
        return self.sessionStore.load_session(recipientId, deviceId)

    def store_session(self, recipientId, deviceId, sessionRecord):
        self.sessionStore.store_session(recipientId, deviceId, sessionRecord)

    def contains_session(self, recipientId, deviceId):
        return self.sessionStore.contains_session(recipientId, deviceId)

    def delete_session(self, recipientId, deviceId):
        self.sessionStore.delete_session(recipientId, deviceId)

    def delete_all_sessions(self, recipientId):
        self.sessionStore.delete_all_sessions(recipientId)

    def load_signed_pre_key(self, signedPreKeyId):
        return self.signedPreKeyStore.load_signed_pre_key(signedPreKeyId)

    def load_signed_pre_keys(self):
        return self.signedPreKeyStore.load_signed_pre_keys()

    def store_signed_pre_key(self, signedPreKeyId, signedPreKeyRecord):
        self.signedPreKeyStore.store_signed_pre_key(signedPreKeyId, signedPreKeyRecord)

    def contains_signed_pre_key(self, signedPreKeyId):
        return self.signedPreKeyStore.contains_signed_pre_key(signedPreKeyId)

    def remove_signed_pre_key(self, signedPreKeyId):
        return self.signedPreKeyStore.contains_signed_pre_key()
