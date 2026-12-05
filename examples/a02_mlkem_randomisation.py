import oqs
import secrets

ALGORITHM = "ML-KEM-768"

with oqs.KeyEncapsulation(ALGORITHM) as alice:

    public_key = alice.generate_keypair()

    with oqs.KeyEncapsulation(ALGORITHM) as bob:

        ciphertext_1, secret_1 = (
            bob.encap_secret(public_key)
        )

        ciphertext_2, secret_2 = (
            bob.encap_secret(public_key)
        )

    recovered_1 = alice.decap_secret(ciphertext_1)
    recovered_2 = alice.decap_secret(ciphertext_2)

    print(
        "Ciphertexts identical:",
        ciphertext_1 == ciphertext_2
    )

    print(
        "Shared secrets identical:",
        secrets.compare_digest(secret_1, secret_2)
    )

    print(
        "First decapsulation valid:",
        secrets.compare_digest(secret_1, recovered_1)
    )

    print(
        "Second decapsulation valid:",
        secrets.compare_digest(secret_2, recovered_2)
    )
