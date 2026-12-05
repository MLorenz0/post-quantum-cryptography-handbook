import os
import secrets

import oqs

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


ALGORITHM = "ML-KEM-768"

MESSAGE = b"Confidential industrial data"

CONTEXT = b"PQC-LAB-IMPLICIT-REJECTION-v1"


def derive_key(secret, salt):

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=CONTEXT
    ).derive(secret)


with oqs.KeyEncapsulation(ALGORITHM) as alice:

    public_key = alice.generate_keypair()

    with oqs.KeyEncapsulation(ALGORITHM) as bob:

        kem_ciphertext, original_secret = (
            bob.encap_secret(public_key)
        )

    salt = os.urandom(32)
    nonce = os.urandom(12)

    original_key = derive_key(
        original_secret,
        salt
    )

    encrypted_data = AESGCM(
        original_key
    ).encrypt(
        nonce,
        MESSAGE,
        CONTEXT
    )

    # Modify one bit of the KEM ciphertext.
    modified_ciphertext = bytearray(
        kem_ciphertext
    )

    modified_ciphertext[0] ^= 0x01

    modified_ciphertext = bytes(
        modified_ciphertext
    )

    # ML-KEM still returns a shared secret.
    recovered_secret = alice.decap_secret(
        modified_ciphertext
    )

    recovered_key = derive_key(
        recovered_secret,
        salt
    )

    print(
        "Decapsulation returned:",
        len(recovered_secret),
        "bytes"
    )

    print(
        "Shared secrets match:",
        secrets.compare_digest(
            original_secret,
            recovered_secret
        )
    )

    print(
        "Derived AES keys match:",
        secrets.compare_digest(
            original_key,
            recovered_key
        )
    )

    # Attempt authenticated decryption.
    try:

        AESGCM(recovered_key).decrypt(
            nonce,
            encrypted_data,
            CONTEXT
        )

    except InvalidTag:

        print("AES-GCM authentication: FAILED")
        print("Application data: REJECTED")

    else:

        raise RuntimeError(
            "Unexpected authentication success"
        )
