import abc

from ..identitykey import IdentityKey
from ..identitykeypair import IdentityKeyPair
from ..state.prekeyrecord import PreKeyRecord
from .sessionrecord import SessionRecord
from .signedprekeyrecord import SignedPreKeyRecord


class Store:
    __metaclass__ = abc.ABCMeta

    @abc.abstractmethod
    def get_identity_key_pair(self) -> IdentityKeyPair:
        pass

    @abc.abstractmethod
    def get_local_registration_id(self) -> int:
        pass

    @abc.abstractmethod
    def save_identity(self, recipientId: str, identityKey: IdentityKey) -> None:
        pass

    @abc.abstractmethod
    def is_trusted_identity(self, recipientId: str, identityKey: IdentityKey) -> bool:
        pass

    @abc.abstractmethod
    def load_pre_key(self, preKeyId: int) -> PreKeyRecord:
        pass

    @abc.abstractmethod
    def store_pre_key(self, preKeyId: int, preKeyRecord: PreKeyRecord):
        pass

    @abc.abstractmethod
    def contains_pre_key(self, preKeyId: int) -> bool:
        pass

    @abc.abstractmethod
    def remove_pre_key(self, preKeyId: int) -> None:
        pass

    @abc.abstractmethod
    def load_signed_pre_key(self, signedPreKeyId: int) -> SignedPreKeyRecord:
        pass

    @abc.abstractmethod
    def load_signed_pre_keys(self) -> list[SignedPreKeyRecord]:
        pass

    @abc.abstractmethod
    def store_signed_pre_key(
        self, signedPreKeyId: int, signedPreKeyRecord: SignedPreKeyRecord
    ) -> None:
        pass

    @abc.abstractmethod
    def contains_signed_pre_key(self, signedPreKeyId: int) -> bool:
        pass

    @abc.abstractmethod
    def remove_signed_pre_key(self, signedPreKeyId: int) -> None:
        pass

    @abc.abstractmethod
    def load_session(self, recipientId: str, deviceId: int) -> SessionRecord:
        pass

    @abc.abstractmethod
    def store_session(
        self, recipientId: str, deviceId: int, sessionRecord: SessionRecord
    ) -> None:
        pass

    @abc.abstractmethod
    def contains_session(self, recipientId: str, deviceId: int) -> bool:
        pass

    @abc.abstractmethod
    def delete_session(self, recipientId: str, deviceId: int) -> None:
        pass

    @abc.abstractmethod
    def delete_all_sessions(self, recipientId: str) -> None:
        pass
