from __future__ import annotations

from ..ecc.djbec import CurvePublicKey
from ..ecc.djbec import EdPublicKey
from ..ecc.ec import ECPublicKey
from ..identitykey import IdentityKey


class PreKeyBundle:
    def __init__(
        self,
        registrationId: int,
        deviceId: int,
        preKeyId: int,
        ECPublicKey_preKeyPublic: ECPublicKey,
        signedPreKeyId: int,
        ECPublicKey_signedPreKeyPublic: ECPublicKey,
        signedPreKeySignature: bytes,
        identityKey: IdentityKey,
    ) -> None:
        self.registrationId = registrationId
        self.deviceId = deviceId
        self.preKeyId = preKeyId
        self.preKeyPublic = ECPublicKey_preKeyPublic
        self.signedPreKeyId = signedPreKeyId
        self.signedPreKeyPublic = ECPublicKey_signedPreKeyPublic
        self.signedPreKeySignature = signedPreKeySignature
        self.identityKey = identityKey

    def get_device_id(self) -> int:
        return self.deviceId

    def get_pre_key_id(self) -> int:
        return self.preKeyId

    def get_pre_key(self) -> ECPublicKey:
        return self.preKeyPublic

    def get_signed_pre_key_id(self) -> int:
        return self.signedPreKeyId

    def get_signed_pre_key(self) -> ECPublicKey:
        return self.signedPreKeyPublic

    def get_signed_pre_key_signature(self) -> bytes:
        return self.signedPreKeySignature

    def get_identity_key(self) -> IdentityKey:
        return self.identityKey

    def get_registration_id(self) -> int:
        return self.registrationId

    def get_session_version(self) -> int:
        publicKey = self.identityKey.get_public_key()
        if isinstance(publicKey, CurvePublicKey):
            return 3

        elif isinstance(publicKey, EdPublicKey):
            return 4

        else:
            breakpoint()
            raise AssertionError("Unknown session version")
