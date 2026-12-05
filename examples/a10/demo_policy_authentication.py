import json

from dataclasses import replace

from crypto_registry import (
    create_registry
)

from crypto_policy import (
    CryptoPolicy,
    PolicyManager,
    PolicyError,
    create_policy
)


DOMAIN = b"CryptoAgilityPolicy-v1\x00"

MAX_POLICY_SIZE = 4096


class AuthenticatedPolicyInstaller:

    def __init__(
        self,
        manager,
        authority_provider,
        trusted_authority_key
    ):

        self.manager = manager

        self.authority_provider = (
            authority_provider
        )

        self.trusted_authority_key = (
            trusted_authority_key
        )

    def install(
        self,
        policy_bytes,
        signature
    ):

        if len(policy_bytes) > (
            MAX_POLICY_SIZE
        ):

            raise PolicyError(
                "Policy exceeds maximum size"
            )

        valid = (
            self.authority_provider.verify(
                self.trusted_authority_key,
                DOMAIN + policy_bytes,
                signature
            )
        )

        if not valid:

            raise PolicyError(
                "Policy authentication failed"
            )

        try:

            data = json.loads(
                policy_bytes.decode("utf-8")
            )

            policy = CryptoPolicy(
                **data
            )

            policy.validate()

        except (
            TypeError,
            ValueError,
            UnicodeDecodeError
        ) as error:

            raise PolicyError(
                "Invalid policy format"
            ) from error

        if policy.to_bytes() != (
            policy_bytes
        ):

            raise PolicyError(
                "Non-canonical policy encoding"
            )

        self.manager.install(
            policy
        )


def sign_policy(
    authority,
    private_key,
    policy
):

    policy_bytes = policy.to_bytes()

    signature = authority.sign(
        private_key,
        DOMAIN + policy_bytes
    )

    return policy_bytes, signature


def expect_rejection(
    description,
    operation
):

    try:

        operation()

    except PolicyError as error:

        print(
            description,
            "REJECTED:",
            error
        )

    else:

        raise RuntimeError(
            "Unauthorised policy accepted"
        )


def main():

    registry = create_registry()

    authority = registry.get_signature(
        "ML-DSA-65"
    )

    authority_keys = (
        authority.generate_keypair()
    )

    manager = PolicyManager(
        create_policy(
            "conventional",
            1
        ),
        registry
    )

    installer = (
        AuthenticatedPolicyInstaller(
            manager,
            authority,
            authority_keys.public_key
        )
    )

    hybrid_policy = create_policy(
        "hybrid",
        2
    )

    policy_bytes, signature = sign_policy(
        authority,
        authority_keys.private_key,
        hybrid_policy
    )

    installer.install(
        policy_bytes,
        signature
    )

    print(
        "Authentic hybrid policy accepted"
    )

    pqc_policy = create_policy(
        "post-quantum",
        3
    )

    policy_bytes, signature = sign_policy(
        authority,
        authority_keys.private_key,
        pqc_policy
    )

    installer.install(
        policy_bytes,
        signature
    )

    print(
        "Authentic PQC policy accepted"
    )

    modified_policy = replace(
        pqc_policy,
        version=4
    )

    expect_rejection(
        "Modified policy",
        lambda: installer.install(
            modified_policy.to_bytes(),
            signature
        )
    )

    attacker_keys = (
        authority.generate_keypair()
    )

    forged_bytes, forged_signature = (
        sign_policy(
            authority,
            attacker_keys.private_key,
            modified_policy
        )
    )

    expect_rejection(
        "Unauthorised signing authority",
        lambda: installer.install(
            forged_bytes,
            forged_signature
        )
    )

    expect_rejection(
        "Authentic policy replay",
        lambda: installer.install(
            policy_bytes,
            signature
        )
    )

    downgrade_policy = create_policy(
        "conventional",
        4
    )

    downgrade_bytes, downgrade_signature = (
        sign_policy(
            authority,
            authority_keys.private_key,
            downgrade_policy
        )
    )

    expect_rejection(
        "Authentic but prohibited downgrade",
        lambda: installer.install(
            downgrade_bytes,
            downgrade_signature
        )
    )

    print(
        "Active policy:",
        manager.current
    )


if __name__ == "__main__":

    main()
