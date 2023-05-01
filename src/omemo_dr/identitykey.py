from __future__ import annotations

from typing import NoReturn
from typing import Optional
from typing import Union

from .ecc.curve import Curve
from .ecc.ec import ECPublicKey


class IdentityKey:
    def __init__(
        self,
        ec_pub_key_or_bytes: Union[ECPublicKey, bytes, bytearray],
        offset: Optional[int] = None,
    ) -> None:
        if isinstance(ec_pub_key_or_bytes, ECPublicKey):
            self.public_key = ec_pub_key_or_bytes
        else:
            assert offset is not None
            self.public_key = Curve.decode_point(bytearray(ec_pub_key_or_bytes), offset)

    def get_public_key(self) -> ECPublicKey:
        return self.public_key

    def serialize(self) -> bytes:
        return self.public_key.serialize()

    def get_fingerprint(self) -> NoReturn:
        raise Exception("IMPL ME")

    def __eq__(self, other: object) -> bool:
        assert isinstance(other, IdentityKey)
        return self.public_key == other.get_public_key()

    def hash_code(self) -> NoReturn:
        raise Exception("IMPL ME")
