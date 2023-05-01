from __future__ import annotations

from ..ecc.ec import ECPublicKey
from ..ecc.eckeypair import ECKeyPair
from ..identitykey import IdentityKey
from ..identitykeypair import IdentityKeyPair


class AliceAxolotlParameters:
    def __init__(
        self,
        ourIdentityKey: IdentityKeyPair,
        ourBaseKey: ECKeyPair,
        theirIdentityKey: IdentityKey,
        theirSignedPreKey: ECPublicKey,
        theirRatchetKey: ECPublicKey,
        theirOneTimePreKey: ECPublicKey,
    ) -> None:
        self.ourBaseKey = ourBaseKey
        self.ourIdentityKey = ourIdentityKey
        self.theirSignedPreKey = theirSignedPreKey
        self.theirRatchetKey = theirRatchetKey
        self.theirIdentityKey = theirIdentityKey
        self.theirOneTimePreKey = theirOneTimePreKey

        if (
            ourBaseKey is None
            or ourIdentityKey is None
            or theirSignedPreKey is None
            or theirRatchetKey is None
            or theirIdentityKey is None
            or theirSignedPreKey is None
        ):
            raise ValueError("Null value!")

    def get_our_identity_key(self) -> IdentityKeyPair:
        return self.ourIdentityKey

    def get_our_base_key(self) -> ECKeyPair:
        return self.ourBaseKey

    def get_their_identity_key(self) -> IdentityKey:
        return self.theirIdentityKey

    def get_their_signed_pre_key(self) -> ECPublicKey:
        return self.theirSignedPreKey

    def get_their_one_time_pre_key(self) -> ECPublicKey:
        return self.theirOneTimePreKey

    def get_their_ratchet_key(self) -> ECPublicKey:
        return self.theirRatchetKey

    @staticmethod
    def new_builder() -> AliceAxolotlParameters.Builder:
        return AliceAxolotlParameters.Builder()

    class Builder:
        def __init__(self):
            self.ourIdentityKey = None
            self.ourBaseKey = None
            self.theirIdentityKey = None
            self.theirSignedPreKey = None
            self.theirRatchetKey = None
            self.theirOneTimePreKey = None

        def set_our_identity_key(
            self, ourIdentityKey: IdentityKeyPair
        ) -> AliceAxolotlParameters.Builder:
            self.ourIdentityKey = ourIdentityKey
            return self

        def set_our_base_key(self, ourBaseKey: ECKeyPair):
            self.ourBaseKey = ourBaseKey
            return self

        def set_their_ratchet_key(self, theirRatchetKey: ECKeyPair):
            self.theirRatchetKey = theirRatchetKey
            return self

        def set_their_identity_key(self, theirIdentityKey):
            self.theirIdentityKey = theirIdentityKey
            return self

        def set_their_signed_pre_key(self, theirSignedPreKey):
            self.theirSignedPreKey = theirSignedPreKey
            return self

        def set_their_one_time_pre_key(self, theirOneTimePreKey: ECPublicKey):
            self.theirOneTimePreKey = theirOneTimePreKey
            return self

        def create(self):
            return AliceAxolotlParameters(
                self.ourIdentityKey,
                self.ourBaseKey,
                self.theirIdentityKey,
                self.theirSignedPreKey,
                self.theirRatchetKey,
                self.theirOneTimePreKey,
            )
