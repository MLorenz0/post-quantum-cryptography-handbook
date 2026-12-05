import oqs

PARAMETERS = {
    "128S": (32, 64, 7856),
    "128F": (32, 64, 17088),
    "192S": (48, 96, 16224),
    "192F": (48, 96, 35664),
    "256S": (64, 128, 29792),
    "256F": (64, 128, 49856)
}

HASH_FAMILIES = ["SHA2", "SHAKE"]

MESSAGE = b"Post-Quantum Hash-Based Signature Test"

enabled = set(
    oqs.get_enabled_sig_mechanisms()
)

print(
    f"{'Algorithm':<30}"
    f"{'Public key':>12}"
    f"{'Private key':>13}"
    f"{'Signature':>12}"
    f"{'Result':>9}"
)

print("-" * 76)

for family in HASH_FAMILIES:

    for parameter, expected in PARAMETERS.items():

        algorithm = (
            f"SLH_DSA_PURE_{family}_{parameter}"
        )

        if algorithm not in enabled:
            print(f"{algorithm:<30} NOT AVAILABLE")
            continue

        with oqs.Signature(algorithm) as signer:

            public_key = signer.generate_keypair()
            private_key = signer.export_secret_key()

            signature = signer.sign(MESSAGE)

            with oqs.Signature(algorithm) as verifier:

                valid = verifier.verify(
                    MESSAGE,
                    signature,
                    public_key
                )

            actual = (
                len(public_key),
                len(private_key),
                len(signature)
            )

            sizes_valid = actual == expected

            result = (
                "PASS"
                if valid and sizes_valid
                else "FAIL"
            )

            print(
                f"{algorithm:<30}"
                f"{actual[0]:>12}"
                f"{actual[1]:>13}"
                f"{actual[2]:>12}"
                f"{result:>9}"
            )

            if not valid or not sizes_valid:
                raise RuntimeError(
                    f"Test failed: {algorithm}"
                )
