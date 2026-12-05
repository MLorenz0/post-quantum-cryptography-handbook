import oqs

ALGORITHMS = [
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87"
]

MESSAGE = b"Post-Quantum Signature Test"

print(
    f"{'Algorithm':<15}"
    f"{'Public key':>12}"
    f"{'Private key':>13}"
    f"{'Signature':>12}"
    f"{'Result':>9}"
)

print("-" * 61)

for algorithm in ALGORITHMS:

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

        result = "PASS" if valid else "FAIL"

        print(
            f"{algorithm:<15}"
            f"{len(public_key):>12}"
            f"{len(private_key):>13}"
            f"{len(signature):>12}"
            f"{result:>9}"
        )

        if not valid:
            raise RuntimeError(
                f"{algorithm}: verification failed"
            )
