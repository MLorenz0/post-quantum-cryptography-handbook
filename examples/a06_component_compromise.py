import os
import secrets

import oqs

from cryptography.exceptions import InvalidTag

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey
)

from a06_hybrid_crypto import (
    ALGORITHM,
    MAGIC,
    VERSION,
    SUITE,
    HEADER,
    export_public_key,
    x25519_exchange,
    derive_hybrid_key
)


MESSAGE = b"Confidential industrial firmware"

# --------------------------------------------------
# Establish genuine shared secrets
# --------------------------------------------------

alice_x_private = X25519PrivateKey.generate()

alice_x_public = export_public_key(
    alice_x_private
)

bob_x_private = X25519PrivateKey.generate()

bob_x_public = export_public_key(
    bob_x_private
)

classical_secret = x25519_exchange(
    bob_x_private,
    alice_x_public
)

with oqs.KeyEncapsulation(ALGORITHM) as alice:

    alice_kem_public = alice.generate_keypair()

    with oqs.KeyEncapsulation(ALGORITHM) as bob:

        kem_ciphertext, pqc_secret = (
            bob.encap_secret(alice_kem_public)
        )

    recovered_pqc_secret = alice.decap_secret(
        kem_ciphertext
    )

assert secrets.compare_digest(
    pqc_secret,
    recovered_pqc_secret
)

public_bundle = (
    alice_x_public + alice_kem_public
)

salt = os.urandom(32)

nonce = os.urandom(12)

header = HEADER.pack(
    MAGIC,
    VERSION,
    SUITE,
    len(MESSAGE)
)

aad = (
    header
    + bob_x_public
    + kem_ciphertext
    + salt
    + nonce
)

# --------------------------------------------------
# Encrypt using both genuine shared secrets
# --------------------------------------------------

legitimate_key = derive_hybrid_key(
    classical_secret,
    pqc_secret,
    salt,
    public_bundle,
    aad
)

encrypted_data = AESGCM(
    legitimate_key
).encrypt(
    nonce,
    MESSAGE,
    aad
)


# --------------------------------------------------
# Simulate different attacker knowledge scenarios
# --------------------------------------------------

scenarios = [
    (
        "Neither component compromised",
        False,
        False
    ),
    (
        "Only X25519 compromised",
        True,
        False
    ),
    (
        "Only ML-KEM compromised",
        False,
        True
    ),
    (
        "Both components compromised",
        True,
        True
    )
]

for description, knows_classical, knows_pqc in scenarios:

    attacker_classical_secret = (
        classical_secret
        if knows_classical
        else os.urandom(32)
    )

    attacker_pqc_secret = (
        pqc_secret
        if knows_pqc
        else os.urandom(32)
    )

    attacker_key = derive_hybrid_key(
        attacker_classical_secret,
        attacker_pqc_secret,
        salt,
        public_bundle,
        aad
    )

    key_matches = secrets.compare_digest(
        legitimate_key,
        attacker_key
    )

    try:

        recovered = AESGCM(attacker_key).decrypt(
            nonce,
            encrypted_data,
            aad
        )

        success = recovered == MESSAGE

    except InvalidTag:

        success = False

    print(description)

    print(
        "  Classical secret known:",
        knows_classical
    )

    print(
        "  PQC secret known:",
        knows_pqc
    )

    print("  Correct AES key:", key_matches)

    print("  Decryption successful:", success)

    print()

    expected = knows_classical and knows_pqc

    if success != expected:
        raise RuntimeError(
            "Unexpected compromise simulation result"
        )
