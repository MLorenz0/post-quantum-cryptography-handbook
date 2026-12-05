import oqs
import secrets

algorithm = "ML-KEM-768"

# Generate the recipient's key pair
with oqs.KeyEncapsulation(algorithm) as alice:
    public_key = alice.generate_keypair()

    # Encapsulate a shared secret
    with oqs.KeyEncapsulation(algorithm) as bob:
        ciphertext, secret_bob = bob.encap_secret(
            public_key
        )

    # Decapsulate the shared secret
    secret_alice = alice.decap_secret(ciphertext)

    # Compare both shared secrets
    if not secrets.compare_digest(
        secret_alice, secret_bob
    ):
        raise RuntimeError("Shared secrets do not match")

    print("Algorithm:", algorithm)
    print("Public key size:", len(public_key), "bytes")
    print("Ciphertext size:", len(ciphertext), "bytes")
    print("Shared secret size:", len(secret_alice), "bytes")
    print("Functional test: PASSED")
