from dataclasses import dataclass, asdict

import json


class PolicyError(
    RuntimeError
):

    pass


PROFILES = {
    "conventional": {
        "stage": 1,
        "key_establishment": "X25519",
        "signature": "ECDSA-P256"
    },

    "hybrid": {
        "stage": 2,
        "key_establishment":
            "X25519+ML-KEM-768",
        "signature":
            "ECDSA-P256+ML-DSA-65"
    },

    "post-quantum": {
        "stage": 3,
        "key_establishment":
            "ML-KEM-768",
        "signature":
            "ML-DSA-65"
    }
}


@dataclass(frozen=True)
class CryptoPolicy:

    version: int

    profile: str

    key_establishment: str

    signature: str

    key_derivation: str = "HKDF-SHA384"

    encryption: str = "AES-256-GCM"

    def validate(self):

        if (
            type(self.version) is not int
            or self.version < 1
        ):

            raise PolicyError(
                "Invalid policy version"
            )

        if self.profile not in PROFILES:

            raise PolicyError(
                "Unknown cryptographic profile"
            )

        approved = PROFILES[
            self.profile
        ]

        if self.key_establishment != (
            approved["key_establishment"]
        ):

            raise PolicyError(
                "Unauthorised key establishment"
            )

        if self.signature != (
            approved["signature"]
        ):

            raise PolicyError(
                "Unauthorised signature algorithm"
            )

        if self.key_derivation != (
            "HKDF-SHA384"
        ):

            raise PolicyError(
                "Unauthorised key derivation"
            )

        if self.encryption != (
            "AES-256-GCM"
        ):

            raise PolicyError(
                "Unauthorised encryption"
            )

    @property
    def stage(self):

        return PROFILES[
            self.profile
        ]["stage"]

    def to_bytes(self):

        return json.dumps(
            asdict(self),
            sort_keys=True,
            separators=(",", ":")
        ).encode("utf-8")


def create_policy(
    profile,
    version
):

    if profile not in PROFILES:

        raise PolicyError(
            "Unknown profile"
        )

    configuration = PROFILES[
        profile
    ]

    policy = CryptoPolicy(
        version=version,
        profile=profile,
        key_establishment=(
            configuration[
                "key_establishment"
            ]
        ),
        signature=(
            configuration["signature"]
        )
    )

    policy.validate()

    return policy


class PolicyManager:

    def __init__(
        self,
        initial_policy,
        registry
    ):

        self.registry = registry

        self._validate_availability(
            initial_policy
        )

        self._current = initial_policy

    @property
    def current(self):

        return self._current

    def _validate_availability(
        self,
        policy
    ):

        policy.validate()

        self.registry.get_key_establishment(
            policy.key_establishment
        )

        self.registry.get_signature(
            policy.signature
        )

    def install(
        self,
        new_policy
    ):

        self._validate_availability(
            new_policy
        )

        if new_policy.version <= (
            self.current.version
        ):

            raise PolicyError(
                "Policy rollback rejected"
            )

        if new_policy.stage < (
            self.current.stage
        ):

            raise PolicyError(
                "Cryptographic downgrade rejected"
            )

        self._current = new_policy
