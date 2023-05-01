from __future__ import annotations

from ..ecc.curve import Curve
from ..ecc.ec import ECPublicKey
from ..kdf.hkdf import HKDF
from ..state.sessionstate import SessionState
from ..util.byteutil import ByteUtil
from .aliceaxolotlparameters import AliceAxolotlParameters
from .bobaxolotlparamaters import BobAxolotlParameters
from .chainkey import ChainKey
from .rootkey import RootKey


class RatchetingSession:
    @staticmethod
    def initialize_session_as_alice(
        sessionState: SessionState,
        sessionVersion: int,
        parameters: AliceAxolotlParameters,
    ) -> None:
        sessionState.set_session_version(sessionVersion)
        sessionState.set_remote_identity_key(parameters.get_their_identity_key())
        sessionState.set_local_identity_key(
            parameters.get_our_identity_key().get_public_key()
        )

        sendingRatchetKey = Curve.generate_key_pair()
        secrets = bytearray()

        if sessionVersion >= 3:
            secrets.extend(RatchetingSession.get_discontinuity_bytes())

        secrets.extend(
            Curve.calculate_agreement(
                parameters.get_their_signed_pre_key(),
                parameters.get_our_identity_key().get_private_key(),
            )
        )
        secrets.extend(
            Curve.calculate_agreement(
                parameters.get_their_identity_key().get_public_key(),
                parameters.get_our_base_key().get_private_key(),
            )
        )
        secrets.extend(
            Curve.calculate_agreement(
                parameters.get_their_signed_pre_key(),
                parameters.get_our_base_key().get_private_key(),
            )
        )

        if sessionVersion >= 3 and parameters.get_their_one_time_pre_key() is not None:
            secrets.extend(
                Curve.calculate_agreement(
                    parameters.get_their_one_time_pre_key(),
                    parameters.get_our_base_key().get_private_key(),
                )
            )

        derivedKeys = RatchetingSession.calculate_derived_keys(sessionVersion, secrets)
        sendingChain = derivedKeys.get_root_key().create_chain(
            parameters.get_their_ratchet_key(), sendingRatchetKey
        )

        sessionState.add_receiver_chain(
            parameters.get_their_ratchet_key(), derivedKeys.get_chain_key()
        )
        sessionState.set_sender_chain(sendingRatchetKey, sendingChain[1])
        sessionState.set_root_key(sendingChain[0])

    @staticmethod
    def initialize_session_as_bob(
        sessionState: SessionState,
        sessionVersion: int,
        parameters: BobAxolotlParameters,
    ) -> None:
        sessionState.set_session_version(sessionVersion)
        sessionState.set_remote_identity_key(parameters.get_their_identity_key())
        sessionState.set_local_identity_key(
            parameters.get_our_identity_key().get_public_key()
        )

        secrets = bytearray()

        if sessionVersion >= 3:
            secrets.extend(RatchetingSession.get_discontinuity_bytes())

        secrets.extend(
            Curve.calculate_agreement(
                parameters.get_their_identity_key().get_public_key(),
                parameters.get_our_signed_pre_key().get_private_key(),
            )
        )

        secrets.extend(
            Curve.calculate_agreement(
                parameters.get_their_base_key(),
                parameters.get_our_identity_key().get_private_key(),
            )
        )
        secrets.extend(
            Curve.calculate_agreement(
                parameters.get_their_base_key(),
                parameters.get_our_signed_pre_key().get_private_key(),
            )
        )

        if sessionVersion >= 3 and parameters.get_our_one_time_pre_key() is not None:
            secrets.extend(
                Curve.calculate_agreement(
                    parameters.get_their_base_key(),
                    parameters.get_our_one_time_pre_key().get_private_key(),
                )
            )

        derivedKeys = RatchetingSession.calculate_derived_keys(sessionVersion, secrets)
        sessionState.set_sender_chain(
            parameters.get_our_ratchet_key(), derivedKeys.get_chain_key()
        )
        sessionState.set_root_key(derivedKeys.get_root_key())

    @staticmethod
    def get_discontinuity_bytes() -> bytearray:
        return bytearray([0xFF] * 32)

    @staticmethod
    def calculate_derived_keys(sessionVersion: int, masterSecret: bytes) -> DerivedKeys:
        if sessionVersion <= 3:
            domain_separator = "WhisperText"
        else:
            domain_separator = "OMEMO Payload"
        kdf = HKDF(sessionVersion)
        derivedSecretBytes = kdf.derive_secrets(
            masterSecret, bytearray(domain_separator.encode()), 64
        )
        derivedSecrets = ByteUtil.split(derivedSecretBytes, 32, 32)
        return RatchetingSession.DerivedKeys(
            RootKey(kdf, derivedSecrets[0]), ChainKey(kdf, derivedSecrets[1], 0)
        )

    @staticmethod
    def is_alice(ourKey: ECPublicKey, theirKey: ECPublicKey) -> bool:
        return ourKey < theirKey

    class DerivedKeys:
        def __init__(self, rootKey: RootKey, chainKey: ChainKey):
            self.rootKey = rootKey
            self.chainKey = chainKey

        def get_root_key(self):
            return self.rootKey

        def get_chain_key(self):
            return self.chainKey
