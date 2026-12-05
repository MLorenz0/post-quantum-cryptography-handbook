from a07_hybrid_firmware import (
    generate_keypair,
    sign_firmware,
    verify_firmware,
    Policy
)


PRODUCT_A = b"A" * 16

PRODUCT_B = b"B" * 16

FIRMWARE = b"Authentic firmware image"


public_bundle, private_bundle = generate_keypair()


scenarios = [
    ("Correct product and hardware", PRODUCT_A, 1, True),
    ("Incorrect product", PRODUCT_B, 1, False),
    ("Incorrect hardware", PRODUCT_A, 2, False)
]


for description, product, hardware, expected in scenarios:

    package = sign_firmware(
        FIRMWARE,
        product,
        hardware,
        2,
        private_bundle
    )

    try:

        verify_firmware(
            package,
            public_bundle,
            PRODUCT_A,
            1,
            1,
            Policy.AND
        )

        accepted = True

    except ValueError:

        accepted = False

    print(
        description,
        "ACCEPTED" if accepted else "REJECTED"
    )

    if accepted != expected:

        raise RuntimeError(
            "Unexpected target validation result"
        )
