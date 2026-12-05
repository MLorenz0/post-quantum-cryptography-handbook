from a07_hybrid_firmware import (
    generate_keypair,
    sign_firmware,
    build_manifest,
    sign_classical,
    sign_pqc,
    verify_firmware,
    Policy,
    ED_PRIVATE_SIZE,
    ED_OFFSET,
    PQC_OFFSET,
    FIRMWARE_OFFSET
)


PRODUCT_ID = bytes.fromhex(
    "00112233445566778899aabbccddeeff"
)

HARDWARE_REVISION = 1

INSTALLED_VERSION = 1


original_firmware = (
    b"AUTHENTIC INDUSTRIAL FIRMWARE"
)

modified_firmware = (
    b"MODIFIED LABORATORY FIRMWARE"
)


public_bundle, private_bundle = generate_keypair()


original_package = sign_firmware(
    original_firmware,
    PRODUCT_ID,
    HARDWARE_REVISION,
    2,
    private_bundle
)


original_ed_signature = original_package[
    ED_OFFSET:PQC_OFFSET
]

original_pqc_signature = original_package[
    PQC_OFFSET:FIRMWARE_OFFSET
]


# Construct a manifest for the modified firmware.

modified_manifest = build_manifest(
    modified_firmware,
    PRODUCT_ID,
    HARDWARE_REVISION,
    3
)


scenarios = [
    ("Neither compromised", False, False),
    ("Ed25519 compromised", True, False),
    ("ML-DSA compromised", False, True),
    ("Both compromised", True, True)
]


def attacker_construct_package(
    compromised_ed_key=None,
    compromised_pqc_key=None
):

    if compromised_ed_key is not None:

        ed_signature = sign_classical(
            modified_manifest,
            compromised_ed_key
        )

    else:

        ed_signature = original_ed_signature


    if compromised_pqc_key is not None:

        pqc_signature = sign_pqc(
            modified_manifest,
            compromised_pqc_key
        )

    else:

        pqc_signature = original_pqc_signature


    return (
        modified_manifest
        + ed_signature
        + pqc_signature
        + modified_firmware
    )


for description, knows_ed, knows_pqc in scenarios:

    compromised_ed_key = (
        private_bundle[:ED_PRIVATE_SIZE]
        if knows_ed
        else None
    )

    compromised_pqc_key = (
        private_bundle[ED_PRIVATE_SIZE:]
        if knows_pqc
        else None
    )

    forged_package = attacker_construct_package(
        compromised_ed_key,
        compromised_pqc_key
    )

    print(description)

    for policy in (
        Policy.CLASSICAL_ONLY,
        Policy.PQC_ONLY,
        Policy.AND,
        Policy.OR
    ):

        try:

            verify_firmware(
                forged_package,
                public_bundle,
                PRODUCT_ID,
                HARDWARE_REVISION,
                INSTALLED_VERSION,
                policy
            )

            accepted = True

        except ValueError:

            accepted = False


        expected = {
            Policy.CLASSICAL_ONLY: knows_ed,
            Policy.PQC_ONLY: knows_pqc,
            Policy.AND: knows_ed and knows_pqc,
            Policy.OR: knows_ed or knows_pqc
        }[policy]


        print(
            f"  {policy.value:<18}"
            f"{'ACCEPTED' if accepted else 'REJECTED'}"
        )

        if accepted != expected:

            raise RuntimeError(
                "Unexpected compromise simulation result"
            )

    print()
