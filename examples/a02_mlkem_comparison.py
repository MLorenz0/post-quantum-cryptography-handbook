import oqs
import secrets

ALGORITHMS = [
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024"
]

print(
    f"{'Algorithm':<15}"
    f"{'Public key':>12}"
    f"{'Private key':>13}"
    f"{'Ciphertext':>12}"
    f"{'Secret':>9}"
    f"{'Result':>9}"
)

print("-" * 70)

for algorithm in ALGORITHMS:

    with oqs.KeyEncapsulation(algorithm) as alice:

        public_key = alice.generate_keypair()
        private_key = alice.export_secret_key()

        with oqs.KeyEncapsulation(algorithm) as bob:

            ciphertext, secret_bob = (
                bob.encap_secret(public_key)
            )

        secret_alice = alice.decap_secret(
            ciphertext
        )

        match = secrets.compare_digest(
            secret_alice,
            secret_bob
        )

        result = "PASS" if match else "FAIL"

        print(
            f"{algorithm:<15}"
            f"{len(public_key):>12}"
            f"{len(private_key):>13}"
            f"{len(ciphertext):>12}"
            f"{len(secret_alice):>9}"
            f"{result:>9}"
        )

        if not match:
            raise RuntimeError(
                f"{algorithm}: functional test failed"
            )
