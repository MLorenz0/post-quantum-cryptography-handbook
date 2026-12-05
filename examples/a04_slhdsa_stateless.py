import oqs

ALGORITHM = "SLH_DSA_PURE_SHA2_128S"

MESSAGES = [
    b"Firmware release 1.0",
    b"Firmware release 1.1",
    b"Firmware release 1.2"
]

# Generate a persistent laboratory key pair.
with oqs.Signature(ALGORITHM) as signer:

    public_key = signer.generate_keypair()
    private_key = signer.export_secret_key()

signatures = []

# Create an independent signing context
# for each message.
for message in MESSAGES:

    with oqs.Signature(
        ALGORITHM,
        secret_key=private_key
    ) as signer:

        signature = signer.sign(message)

        signatures.append(signature)

        print(
            "Signed:",
            message.decode(),
            "| Signature size:",
            len(signature)
        )

        # Check that the exported key representation
        # has not changed after signing.
        if signer.export_secret_key() != private_key:
            raise RuntimeError(
                "Unexpected private key modification"
            )

# Verify all generated signatures.
with oqs.Signature(ALGORITHM) as verifier:

    for message, signature in zip(
        MESSAGES,
        signatures
    ):

        valid = verifier.verify(
            message,
            signature,
            public_key
        )

        print(
            "Verification:",
            message.decode(),
            "| Valid:",
            valid
        )

        if not valid:
            raise RuntimeError(
                "Signature verification failed"
            )
