CLASSICAL = "X25519"

PQC = "ML-KEM-768"

HYBRID = "X25519+ML-KEM-768"

PREFERENCE = [
    HYBRID,
    PQC,
    CLASSICAL
]


def select_suite(peer_suites, allowed_suites):

    for suite in PREFERENCE:

        if (
            suite in peer_suites
            and suite in allowed_suites
        ):
            return suite

    raise ValueError(
        "No mutually supported authorised suite"
    )


policies = {
    "Compatibility policy": {
        CLASSICAL,
        PQC,
        HYBRID
    },
    "PQC-required policy": {
        PQC,
        HYBRID
    },
    "Hybrid-required policy": {
        HYBRID
    }
}

peer_offers = {
    "Original capabilities": {
        CLASSICAL,
        PQC,
        HYBRID
    },
    "Classical-only offer": {
        CLASSICAL
    },
    "PQC-only offer": {
        PQC
    }
}

for policy_name, allowed in policies.items():

    print(policy_name)

    for offer_name, offered in peer_offers.items():

        try:

            selected = select_suite(
                offered,
                allowed
            )

        except ValueError:

            selected = "REJECTED"

        print(
            f"  {offer_name}: {selected}"
        )

    print()
