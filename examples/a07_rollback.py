from a07_hybrid_firmware import (
    generate_keypair,
    sign_firmware,
    verify_firmware,
    Policy
)


PRODUCT_ID = bytes.fromhex(
    "00112233445566778899aabbccddeeff"
)

HARDWARE_REVISION = 1

INSTALLED_VERSION = 3


public_bundle, private_bundle = generate_keypair()


for version in (1, 2, 3, 4):

    firmware = (
        f"Authentic firmware version {version}"
    ).encode()

    package = sign_firmware(
        firmware,
        PRODUCT_ID,
        HARDWARE_REVISION,
        version,
        private_bundle
    )

    try:

        verify_firmware(
            package,
            public_bundle,
            PRODUCT_ID,
            HARDWARE_REVISION,
            INSTALLED_VERSION,
            Policy.AND
        )

        accepted = True

    except ValueError:

        accepted = False

    print(
        f"Installed version: {INSTALLED_VERSION}"
        f" | Received version: {version}"
        f" | {'ACCEPTED' if accepted else 'REJECTED'}"
    )

    if accepted != (version > INSTALLED_VERSION):

        raise RuntimeError(
            "Unexpected rollback validation result"
        )
