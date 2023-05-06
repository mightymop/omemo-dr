from __future__ import annotations

from ..ecc.djbec import CurvePublicKey
from ..ecc.djbec import EdPublicKey
from ..ecc.ec import ECPublicKey
from ..identitykey import IdentityKey


class PreKeyBundle:
    def __init__(
        self,
        our_device_id: int,
        remote_device_id: int,
        pre_key_id: int,
        ec_public_key_pre_key_public: ECPublicKey,
        signed_pre_key_id: int,
        ec_public_key_signed_pre_key_public: ECPublicKey,
        signed_pre_key_signature: bytes,
        identity_key: IdentityKey,
    ) -> None:
        self._our_device_id = our_device_id
        self._remote_device_id = remote_device_id
        self._pre_key_id = pre_key_id
        self._pre_key_public = ec_public_key_pre_key_public
        self._signed_pre_key_id = signed_pre_key_id
        self._signed_pre_key_public = ec_public_key_signed_pre_key_public
        self._signed_pre_key_signature = signed_pre_key_signature
        self._identity_key = identity_key

    def get_remote_device_id(self) -> int:
        return self._remote_device_id

    def get_pre_key_id(self) -> int:
        return self._pre_key_id

    def get_pre_key(self) -> ECPublicKey:
        return self._pre_key_public

    def get_signed_pre_key_id(self) -> int:
        return self._signed_pre_key_id

    def get_signed_pre_key(self) -> ECPublicKey:
        return self._signed_pre_key_public

    def get_signed_pre_key_signature(self) -> bytes:
        return self._signed_pre_key_signature

    def get_identity_key(self) -> IdentityKey:
        return self._identity_key

    def get_our_device_id(self) -> int:
        return self._our_device_id

    def get_session_version(self) -> int:
        public_key = self._identity_key.get_public_key()
        if isinstance(public_key, CurvePublicKey):
            return 3

        elif isinstance(public_key, EdPublicKey):
            return 4

        else:
            breakpoint()
            raise AssertionError("Unknown session version")
