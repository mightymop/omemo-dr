from __future__ import annotations

from typing import Optional

from ..ecc.ec import ECPublicKey
from ..ecc.eckeypair import ECKeyPair
from ..identitykey import IdentityKey
from ..identitykeypair import IdentityKeyPair


class BobAxolotlParameters:
    def __init__(
        self,
        ourIdentityKey: IdentityKeyPair,
        ourSignedPreKey: ECKeyPair,
        ourRatchetKey: ECKeyPair,
        ourOneTimePreKey: Optional[ECKeyPair],
        theirIdentityKey: IdentityKey,
        theirBaseKey: ECPublicKey,
    ) -> None:
        self.ourIdentityKey = ourIdentityKey
        self.ourSignedPreKey = ourSignedPreKey
        self.ourRatchetKey = ourRatchetKey
        self.ourOneTimePreKey = ourOneTimePreKey
        self.theirIdentityKey = theirIdentityKey
        self.theirBaseKey = theirBaseKey

        if (
            ourIdentityKey is None
            or ourSignedPreKey is None
            or ourRatchetKey is None
            or theirIdentityKey is None
            or theirBaseKey is None
        ):
            raise ValueError("Null value!")

    def get_our_identity_key(self) -> IdentityKeyPair:
        return self.ourIdentityKey

    def get_our_signed_pre_key(self) -> ECKeyPair:
        return self.ourSignedPreKey

    def get_our_one_time_pre_key(self) -> Optional[ECKeyPair]:
        return self.ourOneTimePreKey

    def get_their_identity_key(self) -> IdentityKey:
        return self.theirIdentityKey

    def get_their_base_key(self) -> ECPublicKey:
        return self.theirBaseKey

    def get_our_ratchet_key(self) -> ECKeyPair:
        return self.ourRatchetKey

    @staticmethod
    def new_builder() -> Builder:
        return BobAxolotlParameters.Builder()

    class Builder:
        def __init__(self):
            self.ourIdentityKey = None
            self.ourSignedPreKey = None
            self.ourOneTimePreKey = None
            self.ourRatchetKey = None
            self.theirIdentityKey = None
            self.theirBaseKey = None

        def set_our_identity_key(self, ourIdentityKey):
            self.ourIdentityKey = ourIdentityKey
            return self

        def set_our_signed_pre_key(self, ourSignedPreKey):
            self.ourSignedPreKey = ourSignedPreKey
            return self

        def set_our_one_time_pre_key(self, ourOneTimePreKey):
            self.ourOneTimePreKey = ourOneTimePreKey
            return self

        def set_our_ratchet_key(self, ourRatchetKey):
            self.ourRatchetKey = ourRatchetKey
            return self

        def set_their_identity_key(self, theirIdentityKey):
            self.theirIdentityKey = theirIdentityKey
            return self

        def set_their_base_key(self, theirBaseKey):
            self.theirBaseKey = theirBaseKey
            return self

        def create(self):
            return BobAxolotlParameters(
                self.ourIdentityKey,
                self.ourSignedPreKey,
                self.ourRatchetKey,
                self.ourOneTimePreKey,
                self.theirIdentityKey,
                self.theirBaseKey,
            )
