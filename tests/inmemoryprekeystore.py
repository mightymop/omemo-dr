from omemo_dr.exceptions import InvalidKeyIdException
from omemo_dr.state.prekeyrecord import PreKeyRecord


class InMemoryPreKeyStore:
    def __init__(self) -> None:
        self.store: dict[int, bytes] = {}

    def load_pre_key(self, preKeyId) -> PreKeyRecord:
        if preKeyId not in self.store:
            raise InvalidKeyIdException("No such prekeyRecord!")

        return PreKeyRecord.from_bytes(self.store[preKeyId])

    def store_pre_key(self, preKeyId: int, preKeyRecord: PreKeyRecord) -> None:
        self.store[preKeyId] = preKeyRecord.serialize()

    def contains_pre_key(self, preKeyId: int) -> bool:
        return preKeyId in self.store

    def remove_pre_key(self, preKeyId: int) -> None:
        if preKeyId in self.store:
            del self.store[preKeyId]
