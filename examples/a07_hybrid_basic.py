import oqs

from cryptography.exceptions import InvalidSignature

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey
)


ALGORITHM = "ML-DSA-65"

MESSAGE = b"Authentic industrial firmware"


def verify_ed25519(public_key, message, signature):

    try:

        public_key.verify(
            signature,
            message
        )

        return True

    except InvalidSignature:

        return False


# Generate the classical key pair.

classical_private = Ed25519PrivateKey.generate()

classical_public = classical_private.public_key()


# Generate the post-quantum key pair.

with oqs.Signature(ALGORITHM) as pqc_signer:

    pqc_public = pqc_signer.generate_keypair()

    # Sign the same message using both algorithms.

    classical_signature = classical_private.sign(
        MESSAGE
    )

    pqc_signature = pqc_signer.sign(
        MESSAGE
    )


# Independently verify both signatures.

classical_valid = verify_ed25519(
    classical_public,
    MESSAGE,
    classical_signature
)

with oqs.Signature(ALGORITHM) as pqc_verifier:

    pqc_valid = pqc_verifier.verify(
        MESSAGE,
        pqc_signature,
        pqc_public
    )


# Apply the verification policies.

and_result = classical_valid and pqc_valid

or_result = classical_valid or pqc_valid


print("Classical algorithm: Ed25519")

print("Post-quantum algorithm:", ALGORITHM)

print(
    "Classical signature:",
    len(classical_signature),
    "bytes"
)

print(
    "PQC signature:",
    len(pqc_signature),
    "bytes"
)

print(
    "Combined signature:",
    len(classical_signature + pqc_signature),
    "bytes"
)

print("Classical signature valid:", classical_valid)

print("PQC signature valid:", pqc_valid)

print("AND policy:", and_result)

print("OR policy:", or_result)


if not and_result:

    raise RuntimeError(
        "Hybrid signature verification failed"
    )

print("Functional test: PASSED")
