import oqs

ALGORITHM = "ML-DSA-65"

message = b"Industrial Controller Configuration v1.0"

# Generate the signer's key pair.
with oqs.Signature(ALGORITHM) as signer:

    public_key = signer.generate_keypair()

    # Generate a digital signature.
    signature = signer.sign(message)

    # Verify the signature independently.
    with oqs.Signature(ALGORITHM) as verifier:

        valid = verifier.verify(
            message,
            signature,
            public_key
        )

    print("Algorithm:", ALGORITHM)
    print("Message:", message.decode())
    print("Message size:", len(message), "bytes")
    print("Public key size:", len(public_key), "bytes")
    print("Signature size:", len(signature), "bytes")
    print("Signature valid:", valid)

    if not valid:
        raise RuntimeError("Signature verification failed")
