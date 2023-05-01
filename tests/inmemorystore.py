from __future__ import annotations

from omemo_dr.state.store import Store

from .inmemoryidentitykeystore import InMemoryIdentityKeyStore
from .inmemoryprekeystore import InMemoryPreKeyStore
from .inmemorysessionstore import InMemorySessionStore
from .inmemorysignedprekeystore import InMemorySignedPreKeyStore


class InMemoryStore(Store):
    def __init__(self):
        self.identity_key_store = InMemoryIdentityKeyStore()
        self.pre_key_store = InMemoryPreKeyStore()
        self.signed_pre_key_store = InMemorySignedPreKeyStore()
        self.session_store = InMemorySessionStore()

    def get_identity_key_pair(self):
        return self.identity_key_store.get_identity_key_pair()

    def get_local_registration_id(self):
        return self.identity_key_store.get_local_registration_id()

    def save_identity(self, recipient_id, identity_key):
        self.identity_key_store.save_identity(recipient_id, identity_key)

    def is_trusted_identity(self, recipient_id, identity_key):
        return self.identity_key_store.is_trusted_identity(recipient_id, identity_key)

    def load_pre_key(self, pre_key_id):
        return self.pre_key_store.load_pre_key(pre_key_id)

    def store_pre_key(self, pre_key_id, pre_key_record):
        self.pre_key_store.store_pre_key(pre_key_id, pre_key_record)

    def contains_pre_key(self, pre_key_id):
        return self.pre_key_store.contains_pre_key(pre_key_id)

    def remove_pre_key(self, pre_key_id):
        self.pre_key_store.remove_pre_key(pre_key_id)

    def load_session(self, recipient_id, device_id):
        return self.session_store.load_session(recipient_id, device_id)

    def store_session(self, recipient_id, device_id, session_record):
        self.session_store.store_session(recipient_id, device_id, session_record)

    def contains_session(self, recipient_id, device_id):
        return self.session_store.contains_session(recipient_id, device_id)

    def delete_session(self, recipient_id, device_id):
        self.session_store.delete_session(recipient_id, device_id)

    def delete_all_sessions(self, recipient_id):
        self.session_store.delete_all_sessions(recipient_id)

    def load_signed_pre_key(self, signed_pre_key_id):
        return self.signed_pre_key_store.load_signed_pre_key(signed_pre_key_id)

    def load_signed_pre_keys(self):
        return self.signed_pre_key_store.load_signed_pre_keys()

    def store_signed_pre_key(self, signed_pre_key_id, signed_pre_key_record):
        self.signed_pre_key_store.store_signed_pre_key(
            signed_pre_key_id, signed_pre_key_record
        )

    def contains_signed_pre_key(self, signed_pre_key_id):
        return self.signed_pre_key_store.contains_signed_pre_key(signed_pre_key_id)

    def remove_signed_pre_key(self, signed_pre_key_id):
        return self.signed_pre_key_store.contains_signed_pre_key()
