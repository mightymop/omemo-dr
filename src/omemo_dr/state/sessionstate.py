from __future__ import annotations

from typing import cast
from typing import Optional
from typing import Union

import google.protobuf.message

from ..ecc.curve import Curve
from ..ecc.djbec import CurvePublicKey
from ..ecc.ec import ECPublicKey
from ..ecc.eckeypair import ECKeyPair
from ..identitykeypair import IdentityKey
from ..identitykeypair import IdentityKeyPair
from ..kdf.hkdf import HKDF
from ..kdf.messagekeys import MessageKeys
from ..ratchet.chainkey import ChainKey
from ..ratchet.rootkey import RootKey
from . import storageprotos_pb2 as storageprotos


class SessionState:
    def __init__(
        self, session: Optional[Union[SessionState, SessionStructureProto]] = None
    ) -> None:
        if session is None:
            self.sessionStructure = cast(
                SessionStructureProto, storageprotos.SessionStructure()
            )

        elif isinstance(session, SessionState):
            self.sessionStructure = cast(
                SessionStructureProto, storageprotos.SessionStructure()
            )
            self.sessionStructure.CopyFrom(session.get_structure())

        else:
            self.sessionStructure = session

    def get_structure(self) -> SessionStructureProto:
        return self.sessionStructure

    def get_alice_base_key(self) -> bytes:
        return self.sessionStructure.aliceBaseKey

    def set_alice_base_key(self, aliceBaseKey: bytes) -> None:
        self.sessionStructure.aliceBaseKey = aliceBaseKey

    def set_session_version(self, version: int) -> None:
        self.sessionStructure.sessionVersion = version

    def get_session_version(self) -> int:
        sessionVersion = self.sessionStructure.sessionVersion
        return 2 if sessionVersion == 0 else sessionVersion

    def set_remote_identity_key(self, identityKey: IdentityKey) -> None:
        self.sessionStructure.remoteIdentityPublic = identityKey.serialize()

    def set_local_identity_key(self, identityKey: IdentityKey) -> None:
        self.sessionStructure.localIdentityPublic = identityKey.serialize()

    def get_remote_identity_key(self) -> IdentityKey:
        assert self.sessionStructure.remoteIdentityPublic is not None
        return IdentityKey(self.sessionStructure.remoteIdentityPublic, 0)

    def get_local_identity_key(self) -> IdentityKey:
        return IdentityKey(self.sessionStructure.localIdentityPublic, 0)

    def get_previous_counter(self) -> int:
        return self.sessionStructure.previousCounter

    def set_previous_counter(self, previousCounter: int) -> None:
        self.sessionStructure.previousCounter = previousCounter

    def get_root_key(self) -> RootKey:
        return RootKey(HKDF(self.get_session_version()), self.sessionStructure.rootKey)

    def set_root_key(self, rootKey: RootKey) -> None:
        self.sessionStructure.rootKey = rootKey.get_key_bytes()

    def get_sender_ratchet_key(self) -> CurvePublicKey:
        key = Curve.decode_point(
            bytearray(self.sessionStructure.senderChain.senderRatchetKey), 0
        )
        assert isinstance(key, CurvePublicKey)
        return key

    def get_sender_ratchet_key_pair(self) -> ECKeyPair:
        publicKey = self.get_sender_ratchet_key()
        privateKey = Curve.decode_private_point(
            self.sessionStructure.senderChain.senderRatchetKeyPrivate
        )

        return ECKeyPair(publicKey, privateKey)

    def has_receiver_chain(self, ECPublickKey_senderEphemeral: CurvePublicKey) -> bool:
        return self.get_receiver_chain(ECPublickKey_senderEphemeral) is not None

    def has_sender_chain(self) -> bool:
        return self.sessionStructure.HasField("senderChain")

    def get_receiver_chain(
        self, ECPublickKey_senderEphemeral: CurvePublicKey
    ) -> Optional[tuple[ChainStructureProto, int]]:
        receiverChains = self.sessionStructure.receiverChains
        index = 0
        for receiverChain in receiverChains:
            chainSenderRatchetKey = Curve.decode_point(
                bytearray(receiverChain.senderRatchetKey), 0
            )
            if chainSenderRatchetKey == ECPublickKey_senderEphemeral:
                return (receiverChain, index)

            index += 1

    def get_receiver_chain_key(
        self, ECPublicKey_senderEphemeral: CurvePublicKey
    ) -> ChainKey:
        receiverChainAndIndex = self.get_receiver_chain(ECPublicKey_senderEphemeral)
        assert receiverChainAndIndex is not None
        receiverChain = receiverChainAndIndex[0]
        assert receiverChain is not None

        return ChainKey(
            HKDF(self.get_session_version()),
            receiverChain.chainKey.key,
            receiverChain.chainKey.index,
        )

    def add_receiver_chain(
        self, ECPublickKey_senderRatchetKey: CurvePublicKey, chainKey: ChainKey
    ) -> None:
        senderRatchetKey = ECPublickKey_senderRatchetKey

        chain = cast(
            ChainStructureProto,
            storageprotos.SessionStructure.Chain(),  # pyright: ignore
        )
        chain.senderRatchetKey = senderRatchetKey.serialize()
        chain.chainKey.key = chainKey.get_key()
        chain.chainKey.index = chainKey.get_index()

        self.sessionStructure.receiverChains.extend([chain])

        if len(self.sessionStructure.receiverChains) > 5:
            del self.sessionStructure.receiverChains[0]

    def set_sender_chain(
        self, ECKeyPair_senderRatchetKeyPair: ECKeyPair, chainKey: ChainKey
    ) -> None:
        senderRatchetKeyPair = ECKeyPair_senderRatchetKeyPair

        self.sessionStructure.senderChain.senderRatchetKey = (
            senderRatchetKeyPair.get_public_key().serialize()
        )
        self.sessionStructure.senderChain.senderRatchetKeyPrivate = (
            senderRatchetKeyPair.get_private_key().serialize()
        )
        self.sessionStructure.senderChain.chainKey.key = chainKey.key
        self.sessionStructure.senderChain.chainKey.index = chainKey.index

    def get_sender_chain_key(self) -> ChainKey:
        chainKeyStructure = self.sessionStructure.senderChain.chainKey
        return ChainKey(
            HKDF(self.get_session_version()),
            chainKeyStructure.key,
            chainKeyStructure.index,
        )

    def set_sender_chain_key(self, ChainKey_nextChainKey: ChainKey) -> None:
        nextChainKey = ChainKey_nextChainKey

        self.sessionStructure.senderChain.chainKey.key = nextChainKey.get_key()
        self.sessionStructure.senderChain.chainKey.index = nextChainKey.get_index()

    def has_message_keys(
        self, ECPublickKey_senderEphemeral: CurvePublicKey, counter: int
    ) -> bool:
        senderEphemeral = ECPublickKey_senderEphemeral
        chainAndIndex = self.get_receiver_chain(senderEphemeral)
        assert chainAndIndex is not None
        chain = chainAndIndex[0]
        if chain is None:
            return False

        messageKeyList = chain.messageKeys
        for messageKey in messageKeyList:
            if messageKey.index == counter:
                return True

        return False

    def remove_message_keys(
        self, ECPublicKey_senderEphemeral: CurvePublicKey, counter: int
    ) -> MessageKeys:
        senderEphemeral = ECPublicKey_senderEphemeral
        chainAndIndex = self.get_receiver_chain(senderEphemeral)
        assert chainAndIndex is not None
        chain = chainAndIndex[0]
        assert chain is not None

        messageKeyList = chain.messageKeys
        result = None

        for i in range(0, len(messageKeyList)):
            messageKey = messageKeyList[i]
            if messageKey.index == counter:
                result = MessageKeys(
                    messageKey.cipherKey,
                    messageKey.macKey,
                    messageKey.iv,
                    messageKey.index,
                )
                del messageKeyList[i]
                break

        assert result is not None

        self.sessionStructure.receiverChains[chainAndIndex[1]].CopyFrom(chain)

        return result

    def set_message_keys(
        self, ECPublicKey_senderEphemeral: CurvePublicKey, messageKeys: MessageKeys
    ) -> None:
        senderEphemeral = ECPublicKey_senderEphemeral
        chainAndIndex = self.get_receiver_chain(senderEphemeral)
        assert chainAndIndex is not None
        chain = chainAndIndex[0]
        messageKeyStructure = chain.messageKeys.add()  # pyright: ignore
        messageKeyStructure.cipherKey = messageKeys.get_cipher_key()
        messageKeyStructure.macKey = messageKeys.get_mac_key()
        messageKeyStructure.index = messageKeys.get_counter()
        messageKeyStructure.iv = messageKeys.get_iv()

        self.sessionStructure.receiverChains[chainAndIndex[1]].CopyFrom(chain)

    def set_receiver_chain_key(
        self, ECPublicKey_senderEphemeral: CurvePublicKey, chainKey: ChainKey
    ) -> None:
        senderEphemeral = ECPublicKey_senderEphemeral
        chainAndIndex = self.get_receiver_chain(senderEphemeral)
        assert chainAndIndex is not None
        chain = chainAndIndex[0]
        chain.chainKey.key = chainKey.get_key()
        chain.chainKey.index = chainKey.get_index()

        self.sessionStructure.receiverChains[chainAndIndex[1]].CopyFrom(chain)

    def set_pending_key_exchange(
        self,
        sequence: int,
        ourBaseKey: ECKeyPair,
        ourRatchetKey: ECKeyPair,
        ourIdentityKey: IdentityKeyPair,
    ) -> None:
        structure = cast(
            PendingKeyExchangeStructureProto,
            self.sessionStructure.pending_key_exchange(),  # pyright: ignore
        )
        structure.sequence = sequence
        structure.localBaseKey = ourBaseKey.get_public_key().serialize()
        structure.localBaseKeyPrivate = ourBaseKey.get_private_key().serialize()
        structure.localRatchetKey = ourRatchetKey.get_public_key().serialize()
        structure.localRatchetKeyPrivate = ourRatchetKey.get_private_key().serialize()
        structure.localIdentityKey = ourIdentityKey.get_public_key().serialize()
        structure.localIdentityKeyPrivate = ourIdentityKey.get_private_key().serialize()

        self.sessionStructure.pendingKeyExchange.MergeFrom(structure)

    def get_pending_key_exchange_sequence(self) -> int:
        return self.sessionStructure.pendingKeyExchange.sequence

    def get_pending_key_exchange_base_key(self) -> ECKeyPair:
        publicKey = Curve.decode_point(
            bytearray(self.sessionStructure.pendingKeyExchange.localBaseKey), 0
        )
        privateKey = Curve.decode_private_point(
            self.sessionStructure.pendingKeyExchange.localBaseKeyPrivate
        )
        return ECKeyPair(publicKey, privateKey)

    def get_pending_key_exchange_ratchet_key(self) -> ECKeyPair:
        publicKey = Curve.decode_point(
            bytearray(self.sessionStructure.pendingKeyExchange.localRatchetKey), 0
        )
        privateKey = Curve.decode_private_point(
            self.sessionStructure.pendingKeyExchange.localRatchetKeyPrivate
        )
        return ECKeyPair(publicKey, privateKey)

    def get_pending_key_exchange_identity_key(self) -> IdentityKeyPair:
        publicKey = IdentityKey(
            bytearray(self.sessionStructure.pendingKeyExchange.localIdentityKey), 0
        )

        privateKey = Curve.decode_private_point(
            self.sessionStructure.pendingKeyExchange.localIdentityKeyPrivate
        )
        return IdentityKeyPair.new(publicKey, privateKey)

    def has_pending_key_exchange(self) -> bool:
        return self.sessionStructure.HasField("pendingKeyExchange")

    def set_unacknowledged_pre_key_message(
        self, preKeyId: int, signedPreKeyId: int, baseKey: CurvePublicKey
    ) -> None:
        self.sessionStructure.pendingPreKey.signedPreKeyId = signedPreKeyId
        self.sessionStructure.pendingPreKey.baseKey = baseKey.serialize()

        if preKeyId is not None:
            self.sessionStructure.pendingPreKey.preKeyId = preKeyId

    def has_unacknowledged_pre_key_message(self) -> bool:
        return self.sessionStructure.HasField("pendingPreKey")

    def get_unacknowledged_pre_key_message_items(
        self,
    ) -> UnacknowledgedPreKeyMessageItems:
        preKeyId = None
        if self.sessionStructure.pendingPreKey.HasField("preKeyId"):
            preKeyId = self.sessionStructure.pendingPreKey.preKeyId

        assert preKeyId is not None
        return SessionState.UnacknowledgedPreKeyMessageItems(
            preKeyId,
            self.sessionStructure.pendingPreKey.signedPreKeyId,
            Curve.decode_point(
                bytearray(self.sessionStructure.pendingPreKey.baseKey), 0
            ),
        )

    def clear_unacknowledged_pre_key_message(self) -> None:
        self.sessionStructure.ClearField("pendingPreKey")

    def set_remote_registration_id(self, registrationId: int) -> None:
        self.sessionStructure.remoteRegistrationId = registrationId

    def get_remote_registration_id(self) -> int:
        return self.sessionStructure.remoteRegistrationId

    def set_local_registration_id(self, registrationId: int) -> None:
        self.sessionStructure.localRegistrationId = registrationId

    def get_local_registration_id(self) -> int:
        return self.sessionStructure.localRegistrationId

    def serialize(self) -> bytes:
        return self.sessionStructure.SerializeToString()

    class UnacknowledgedPreKeyMessageItems:
        def __init__(
            self, preKeyId: int, signedPreKeyId: int, baseKey: ECPublicKey
        ) -> None:
            self.preKeyId = preKeyId
            self.signedPreKeyId = signedPreKeyId
            self.baseKey = baseKey

        def get_pre_key_id(self) -> int:
            return self.preKeyId

        def get_signed_pre_key_id(self) -> int:
            return self.signedPreKeyId

        def get_base_key(self) -> ECPublicKey:
            return self.baseKey


class MessageKeyStructureProto(google.protobuf.message.Message):
    index: int
    cipherKey: bytes
    macKey: bytes
    iv: bytes


class ChainKeyStructureProto(google.protobuf.message.Message):
    index: int
    key: bytes


class ChainStructureProto(google.protobuf.message.Message):
    senderRatchetKey: bytes
    senderRatchetKeyPrivate: bytes
    chainKey: ChainKeyStructureProto
    messageKeys: list[MessageKeyStructureProto]


class PendingKeyExchangeStructureProto(google.protobuf.message.Message):
    sequence: int
    localBaseKey: bytes
    localBaseKeyPrivate: bytes
    localRatchetKey: bytes
    localRatchetKeyPrivate: bytes
    localIdentityKey: bytes
    localIdentityKeyPrivate: bytes


class PendingPreKeyStructureProto(google.protobuf.message.Message):
    preKeyId: int
    signedPreKeyId: int
    baseKey: bytes


class SessionStructureProto(google.protobuf.message.Message):
    sessionVersion: int
    localIdentityPublic: bytes
    remoteIdentityPublic: bytes
    rootKey: bytes
    previousCounter: int
    senderChain: ChainStructureProto
    receiverChains: list[ChainStructureProto]
    pendingKeyExchange: PendingKeyExchangeStructureProto
    pendingPreKey: PendingPreKeyStructureProto
    remoteRegistrationId: int
    localRegistrationId: int
    needsRefresh: bool
    aliceBaseKey: bytes
