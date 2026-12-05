import oqs
import secrets

ALGORITHM = "ML-KEM-768"

# Alice generates her encapsulation
# and decapsulation keys.
with oqs.KeyEncapsulation(ALGORITHM) as alice:

    public_key = alice.generate_keypair()

    # Bob uses Alice's public key to
    # encapsulate a shared secret.
    with oqs.KeyEncapsulation(ALGORITHM) as bob:

        ciphertext, secret_bob = bob.encap_secret(
            public_key
        )

    # Alice recovers the shared secret.
    secret_alice = alice.decap_secret(ciphertext)

    # Verify that both shared secrets match.
    match = secrets.compare_digest(
        secret_alice,
        secret_bob
    )

    print("Algorithm:", ALGORITHM)
    print("Public key:", len(public_key), "bytes")
    print("Ciphertext:", len(ciphertext), "bytes")
    print("Shared secret:", len(secret_alice), "bytes")
    print("Shared secrets match:", match)

    if not match:
        raise RuntimeError("Key establishment failed")
