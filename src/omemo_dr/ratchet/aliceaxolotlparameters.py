from __future__ import annotations

from ..ecc.ec import ECPublicKey
from ..ecc.eckeypair import ECKeyPair
from ..identitykey import IdentityKey
from ..identitykeypair import IdentityKeyPair


class AliceAxolotlParameters:
    def __init__(
        self,
        our_identity_key: IdentityKeyPair,
        our_base_key: ECKeyPair,
        their_identity_key: IdentityKey,
        their_signed_pre_key: ECPublicKey,
        their_ratchet_key: ECPublicKey,
        their_one_time_pre_key: ECPublicKey,
    ) -> None:
        self.our_base_key = our_base_key
        self.our_identity_key = our_identity_key
        self.their_signed_pre_key = their_signed_pre_key
        self.their_ratchet_key = their_ratchet_key
        self.their_identity_key = their_identity_key
        self.their_one_time_pre_key = their_one_time_pre_key

        if (
            our_base_key is None
            or our_identity_key is None
            or their_signed_pre_key is None
            or their_ratchet_key is None
            or their_identity_key is None
            or their_signed_pre_key is None
        ):
            raise ValueError("Null value!")

    def get_our_identity_key(self) -> IdentityKeyPair:
        return self.our_identity_key

    def get_our_base_key(self) -> ECKeyPair:
        return self.our_base_key

    def get_their_identity_key(self) -> IdentityKey:
        return self.their_identity_key

    def get_their_signed_pre_key(self) -> ECPublicKey:
        return self.their_signed_pre_key

    def get_their_one_time_pre_key(self) -> ECPublicKey:
        return self.their_one_time_pre_key

    def get_their_ratchet_key(self) -> ECPublicKey:
        return self.their_ratchet_key

    @staticmethod
    def new_builder() -> AliceAxolotlParameters.Builder:
        return AliceAxolotlParameters.Builder()

    class Builder:
        def __init__(self):
            self.our_identity_key = None
            self.our_base_key = None
            self.their_identity_key = None
            self.their_signed_pre_key = None
            self.their_ratchet_key = None
            self.their_one_time_pre_key = None

        def set_our_identity_key(
            self, our_identity_key: IdentityKeyPair
        ) -> AliceAxolotlParameters.Builder:
            self.our_identity_key = our_identity_key
            return self

        def set_our_base_key(self, our_base_key: ECKeyPair):
            self.our_base_key = our_base_key
            return self

        def set_their_ratchet_key(self, their_ratchet_key: ECKeyPair):
            self.their_ratchet_key = their_ratchet_key
            return self

        def set_their_identity_key(self, their_identity_key):
            self.their_identity_key = their_identity_key
            return self

        def set_their_signed_pre_key(self, their_signed_pre_key):
            self.their_signed_pre_key = their_signed_pre_key
            return self

        def set_their_one_time_pre_key(self, their_one_time_pre_key: ECPublicKey):
            self.their_one_time_pre_key = their_one_time_pre_key
            return self

        def create(self):
            return AliceAxolotlParameters(
                self.our_identity_key,
                self.our_base_key,
                self.their_identity_key,
                self.their_signed_pre_key,
                self.their_ratchet_key,
                self.their_one_time_pre_key,
            )
