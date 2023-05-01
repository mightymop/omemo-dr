from omemo_dr.exceptions import InvalidKeyIdException
from omemo_dr.state.signedprekeyrecord import SignedPreKeyRecord


class InMemorySignedPreKeyStore:
    def __init__(self):
        self.store = {}

    def load_signed_pre_key(self, signedPreKeyId):
        if signedPreKeyId not in self.store:
            raise InvalidKeyIdException(
                "No such signedprekeyrecord! %s " % signedPreKeyId
            )

        return SignedPreKeyRecord.from_bytes(self.store[signedPreKeyId])

    def load_signed_pre_keys(self):
        results = []
        for serialized in self.store.values():
            results.append(SignedPreKeyRecord.from_bytes(serialized))

        return results

    def store_signed_pre_key(self, signedPreKeyId, signedPreKeyRecord):
        self.store[signedPreKeyId] = signedPreKeyRecord.serialize()

    def contains_signed_pre_key(self, signedPreKeyId):
        return signedPreKeyId in self.store

    def remove_signed_pre_key(self, signedPreKeyId):
        del self.store[signedPreKeyId]
