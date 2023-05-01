from omemo_dr.exceptions import InvalidKeyIdException
from omemo_dr.state.signedprekeyrecord import SignedPreKeyRecord


class InMemorySignedPreKeyStore:
    def __init__(self):
        self.store = {}

    def load_signed_pre_key(self, signed_pre_key_id):
        if signed_pre_key_id not in self.store:
            raise InvalidKeyIdException(
                "No such signedprekeyrecord! %s " % signed_pre_key_id
            )

        return SignedPreKeyRecord.from_bytes(self.store[signed_pre_key_id])

    def load_signed_pre_keys(self):
        results = []
        for serialized in self.store.values():
            results.append(SignedPreKeyRecord.from_bytes(serialized))

        return results

    def store_signed_pre_key(self, signed_pre_key_id, signed_pre_key_record):
        self.store[signed_pre_key_id] = signed_pre_key_record.serialize()

    def contains_signed_pre_key(self, signed_pre_key_id):
        return signed_pre_key_id in self.store

    def remove_signed_pre_key(self, signed_pre_key_id):
        del self.store[signed_pre_key_id]
