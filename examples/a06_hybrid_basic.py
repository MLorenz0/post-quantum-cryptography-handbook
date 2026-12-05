import os
import hashlib
import secrets

import oqs

from cryptography.hazmat.primitives import hashes

from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey
)

from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat
)


ALGORITHM = "ML-KEM-768"

CONTEXT = b"PQC-LAB-A06-X25519-MLKEM768-v1"


def public_bytes(private_key):

    return private_key.public_key().public_bytes(
        Encoding.Raw,
        PublicFormat.Raw
    )


def derive_hybrid_key(
    classical_secret,
    pqc_secret,
    salt,
    transcript
):

    if len(classical_secret) != 32:
        raise ValueError("Invalid classical secret size")

    if len(pqc_secret) != 32:
        raise ValueError("Invalid PQC secret size")

    combined_secret = (
        classical_secret + pqc_secret
    )

    transcript_hash = hashlib.sha256(
        transcript
    ).digest()

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=CONTEXT + transcript_hash
    ).derive(combined_secret)


# --------------------------------------------------
# Alice: Generate recipient key pairs
# --------------------------------------------------

alice_x25519_private = X25519PrivateKey.generate()

alice_x25519_public = public_bytes(
    alice_x25519_private
)

with oqs.KeyEncapsulation(ALGORITHM) as alice_kem:

    alice_kem_public = alice_kem.generate_keypair()

    # --------------------------------------------------
    # Bob: Conventional key agreement
    # --------------------------------------------------

    bob_x25519_private = X25519PrivateKey.generate()

    bob_x25519_public = public_bytes(
        bob_x25519_private
    )

    bob_classical_secret = bob_x25519_private.exchange(
        X25519PublicKey.from_public_bytes(
            alice_x25519_public
        )
    )

    # --------------------------------------------------
    # Bob: Post-quantum key encapsulation
    # --------------------------------------------------

    with oqs.KeyEncapsulation(ALGORITHM) as bob_kem:

        kem_ciphertext, bob_pqc_secret = (
            bob_kem.encap_secret(alice_kem_public)
        )

    # --------------------------------------------------
    # Alice: Recover both shared secrets
    # --------------------------------------------------

    alice_classical_secret = (
        alice_x25519_private.exchange(
            X25519PublicKey.from_public_bytes(
                bob_x25519_public
            )
        )
    )

    alice_pqc_secret = alice_kem.decap_secret(
        kem_ciphertext
    )


# --------------------------------------------------
# Construct public key establishment transcript
# --------------------------------------------------

transcript = (
    alice_x25519_public
    + alice_kem_public
    + bob_x25519_public
    + kem_ciphertext
)

salt = os.urandom(32)

# --------------------------------------------------
# Derive hybrid symmetric keys
# --------------------------------------------------

bob_key = derive_hybrid_key(
    bob_classical_secret,
    bob_pqc_secret,
    salt,
    transcript
)

alice_key = derive_hybrid_key(
    alice_classical_secret,
    alice_pqc_secret,
    salt,
    transcript
)

# --------------------------------------------------
# Functional verification
# --------------------------------------------------

print("Classical algorithm: X25519")
print("PQC algorithm:", ALGORITHM)

print(
    "Classical secrets match:",
    secrets.compare_digest(
        alice_classical_secret,
        bob_classical_secret
    )
)

print(
    "PQC secrets match:",
    secrets.compare_digest(
        alice_pqc_secret,
        bob_pqc_secret
    )
)

print(
    "Hybrid keys match:",
    secrets.compare_digest(
        alice_key,
        bob_key
    )
)

print(
    "Combined secret size:",
    len(bob_classical_secret + bob_pqc_secret),
    "bytes"
)

print("Derived key size:", len(bob_key), "bytes")

if not secrets.compare_digest(alice_key, bob_key):
    raise RuntimeError("Hybrid key establishment failed")

print("Functional test: PASSED")
