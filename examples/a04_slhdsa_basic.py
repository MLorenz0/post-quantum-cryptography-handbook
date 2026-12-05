import oqs

ALGORITHM = "SLH_DSA_PURE_SHA2_128S"

MESSAGE = b"Industrial Controller Configuration"

if ALGORITHM not in oqs.get_enabled_sig_mechanisms():
    raise RuntimeError(
        f"Algorithm not available: {ALGORITHM}"
    )

# Generate the signing key pair.
with oqs.Signature(ALGORITHM) as signer:

    public_key = signer.generate_keypair()

    # Export the private key for size evaluation.
    private_key = signer.export_secret_key()

    # Generate the digital signature.
    signature = signer.sign(MESSAGE)

    # Verify the signature independently.
    with oqs.Signature(ALGORITHM) as verifier:

        valid = verifier.verify(
            MESSAGE,
            signature,
            public_key
        )

    print("Algorithm:", ALGORITHM)
    print("Public key:", len(public_key), "bytes")
    print("Private key:", len(private_key), "bytes")
    print("Signature:", len(signature), "bytes")
    print("Signature valid:", valid)

    if not valid:
        raise RuntimeError(
            "Signature verification failed"
        )
