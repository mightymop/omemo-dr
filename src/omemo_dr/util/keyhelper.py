from __future__ import annotations

import binascii
import math
import os
import textwrap
import time

from ..ecc.curve import Curve
from ..ecc.eckeypair import ECKeyPair
from ..identitykey import IdentityKey
from ..identitykeypair import IdentityKeyPair
from ..state.prekeyrecord import PreKeyRecord
from ..state.signedprekeyrecord import SignedPreKeyRecord
from .medium import Medium


class KeyHelper:
    @staticmethod
    def generate_identity_key_pair() -> IdentityKeyPair:
        """
        Generate an identity key pair.  Clients should only do this once,
        at install time.
        @return the generated IdentityKeyPair.
        """
        keyPair = Curve.generate_key_pair()
        publicKey = IdentityKey(keyPair.get_public_key())
        serialized = (
            "0a21056e8936e8367f768a7bba008ade7cf58407bdc7a6aae293e2c"
            "b7c06668dcd7d5e12205011524f0c15467100dd603e0d6020f4d293"
            "edfbcd82129b14a88791ac81365c"
        )
        serialized = binascii.unhexlify(serialized.encode())
        identityKeyPair = IdentityKeyPair.new(publicKey, keyPair.get_private_key())
        return identityKeyPair
        # return IdentityKeyPair.form_bytes(serialized)

    @staticmethod
    def generate_registration_id() -> int:
        """
        Generate a registration ID.  Clients should only do this once,
        at install time.
        """
        regId = KeyHelper.get_random_sequence()
        return regId

    @staticmethod
    def get_random_sequence(max: int = 4294967296) -> int:
        size = int(math.log(max) / math.log(2)) / 8
        rand = os.urandom(int(size))
        randh = binascii.hexlify(rand)
        return int(randh, 16)

    @staticmethod
    def generate_pre_keys(start: int, count: int) -> list[PreKeyRecord]:
        """
        Generate a list of PreKeys.  Clients should do this at install time, and
        subsequently any time the list of PreKeys stored on the server runs low.

        PreKey IDs are shorts, so they will eventually be repeated.
        Clients should store PreKeys in a circular buffer, so that they are
        repeated as infrequently as possible.
        """
        results: list[PreKeyRecord] = []
        start -= 1
        for i in range(0, count):
            preKeyId = ((start + i) % (Medium.MAX_VALUE - 1)) + 1
            results.append(PreKeyRecord.new(preKeyId, Curve.generate_key_pair()))

        return results

    @staticmethod
    def generate_signed_pre_key(
        identityKeyPair: IdentityKeyPair, signedPreKeyId: int
    ) -> SignedPreKeyRecord:
        keyPair = Curve.generate_key_pair()
        signature = Curve.calculate_signature(
            identityKeyPair.get_private_key(), keyPair.get_public_key().serialize()
        )

        spk = SignedPreKeyRecord.new(
            signedPreKeyId, int(round(time.time() * 1000)), keyPair, signature
        )

        return spk

    @staticmethod
    def generate_sender_signing_key() -> ECKeyPair:
        return Curve.generate_key_pair()

    @staticmethod
    def generate_sender_key() -> bytes:
        return os.urandom(32)

    @staticmethod
    def generate_sender_key_id() -> int:
        return KeyHelper.get_random_sequence(2147483647)


def get_fingerprint(identity_key: IdentityKeyPair, formatted: bool = False) -> str:
    public_key = identity_key.get_public_key().serialize()
    fingerprint = binascii.hexlify(public_key).decode()[2:]
    if not formatted:
        return fingerprint
    fplen = len(fingerprint)
    wordsize = fplen // 8
    buf = ""
    for word in range(0, fplen, wordsize):
        buf += f"{fingerprint[word : word + wordsize]} "
    buf = textwrap.fill(buf, width=36)
    return buf.rstrip().upper()


class IdentityKeyExtended(IdentityKey):
    def __hash__(self) -> int:
        return hash(self.publicKey.serialize())

    def get_fingerprint(self, formatted: bool = False) -> str:
        return get_fingerprint(self, formatted=formatted)
