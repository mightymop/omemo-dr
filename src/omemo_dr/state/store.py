import abc

from ..identitykey import IdentityKey
from ..identitykeypair import IdentityKeyPair
from ..state.prekeyrecord import PreKeyRecord
from .sessionrecord import SessionRecord
from .signedprekeyrecord import SignedPreKeyRecord


class Store:
    __metaclass__ = abc.ABCMeta

    @abc.abstractmethod
    def getIdentityKeyPair(self) -> IdentityKeyPair:
        pass

    @abc.abstractmethod
    def getLocalRegistrationId(self) -> int:
        pass

    @abc.abstractmethod
    def saveIdentity(self, recipientId: str, identityKey: IdentityKey) -> None:
        pass

    @abc.abstractmethod
    def isTrustedIdentity(self, recipientId: str, identityKey: IdentityKey) -> bool:
        pass

    @abc.abstractmethod
    def loadPreKey(self, preKeyId: int) -> PreKeyRecord:
        pass

    @abc.abstractmethod
    def storePreKey(self, preKeyId: int, preKeyRecord: PreKeyRecord):
        pass

    @abc.abstractmethod
    def containsPreKey(self, preKeyId: int) -> bool:
        pass

    @abc.abstractmethod
    def removePreKey(self, preKeyId: int) -> None:
        pass

    @abc.abstractmethod
    def loadSignedPreKey(self, signedPreKeyId: int) -> SignedPreKeyRecord:
        pass

    @abc.abstractmethod
    def loadSignedPreKeys(self) -> list[SignedPreKeyRecord]:
        pass

    @abc.abstractmethod
    def storeSignedPreKey(
        self, signedPreKeyId: int, signedPreKeyRecord: SignedPreKeyRecord
    ) -> None:
        pass

    @abc.abstractmethod
    def containsSignedPreKey(self, signedPreKeyId: int) -> bool:
        pass

    @abc.abstractmethod
    def removeSignedPreKey(self, signedPreKeyId: int) -> None:
        pass

    @abc.abstractmethod
    def loadSession(self, recipientId: str, deviceId: int) -> SessionRecord:
        pass

    @abc.abstractmethod
    def storeSession(
        self, recipientId: str, deviceId: int, sessionRecord: SessionRecord
    ) -> None:
        pass

    @abc.abstractmethod
    def containsSession(self, recipientId: str, deviceId: int) -> bool:
        pass

    @abc.abstractmethod
    def deleteSession(self, recipientId: str, deviceId: int) -> None:
        pass

    @abc.abstractmethod
    def deleteAllSessions(self, recipientId: str) -> None:
        pass
