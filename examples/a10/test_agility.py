import json

from datetime import datetime, timezone

from pathlib import Path

import cryptography
import oqs

from crypto_registry import (
    create_registry
)

from crypto_policy import (
    create_policy,
    PolicyManager
)


OUTPUT = Path(
    "results/a10/"
    "cryptographic_inventory.json"
)


def generate_inventory(
    registry,
    policy
):

    capabilities = (
        registry.capabilities()
    )

    assets = []

    for name, available in (
        capabilities[
            "key_establishment"
        ].items()
    ):

        assets.append({
            "name": name,

            "function":
                "key_establishment",

            "available":
                available,

            "selected":
                name == (
                    policy.key_establishment
                )
        })

    for name, available in (
        capabilities[
            "signatures"
        ].items()
    ):

        assets.append({
            "name": name,

            "function":
                "digital_signature",

            "available":
                available,

            "selected":
                name == policy.signature
        })

    assets.extend([
        {
            "name": "AES-256-GCM",
            "function":
                "authenticated_encryption",
            "available": True,
            "selected": True
        },
        {
            "name": "HKDF-SHA384",
            "function":
                "key_derivation",
            "available": True,
            "selected": True
        },
        {
            "name": "SHA-384",
            "function":
                "transcript_hashing",
            "available": True,
            "selected": True
        }
    ])

    return {
        "inventory_type":
            "Educational cryptographic inventory",

        "generated_utc":
            datetime.now(
                timezone.utc
            ).isoformat(),

        "application":
            "CryptoAgilityDemo",

        "policy":
            json.loads(
                policy.to_bytes()
            ),

        "libraries": [
            {
                "name": "liboqs",
                "version":
                    oqs.oqs_version()
            },
            {
                "name": "liboqs-python",
                "version":
                    oqs.oqs_python_version()
            },
            {
                "name": "cryptography",
                "version":
                    cryptography.__version__
            }
        ],

        "cryptographic_assets":
            assets,

        "limitations": [
            "Not a complete cryptographic inventory",
            "No CycloneDX schema conformance claimed",
            "Provider availability is not security validation",
            "Transitive dependencies require separate discovery",
            "Private keys and shared secrets are excluded"
        ]
    }


def main():

    registry = create_registry()

    manager = PolicyManager(
        create_policy(
            "hybrid",
            2
        ),
        registry
    )

    inventory = generate_inventory(
        registry,
        manager.current
    )

    OUTPUT.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    OUTPUT.write_text(
        json.dumps(
            inventory,
            indent=4
        ),
        encoding="utf-8"
    )

    print(
        "Inventory generated:",
        OUTPUT
    )


if __name__ == "__main__":

    main()
