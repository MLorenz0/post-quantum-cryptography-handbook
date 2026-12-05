import oqs

ALGORITHM = "ML-DSA-65"

message = b"Industrial Controller Configuration"

with oqs.Signature(ALGORITHM) as signer:

    public_key = signer.generate_keypair()

    signature_1 = signer.sign(message)
    signature_2 = signer.sign(message)
    signature_3 = signer.sign(message)

    print(
        "Signature 1 equals signature 2:",
        signature_1 == signature_2
    )

    print(
        "Signature 2 equals signature 3:",
        signature_2 == signature_3
    )

    with oqs.Signature(ALGORITHM) as verifier:

        for index, signature in enumerate(
            [signature_1, signature_2, signature_3],
            start=1
        ):

            valid = verifier.verify(
                message,
                signature,
                public_key
            )

            print(
                f"Signature {index} valid:",
                valid
            )

            if not valid:
                raise RuntimeError(
                    "Signature verification failed"
                )
