import os
import secrets

import oqs

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


ALGORITHM = "ML-KEM-768"

MESSAGE = b"Confidential industrial configuration"

CONTEXT = b"PQC-LAB-A05-BASIC-v1"


def derive_key(shared_secret, salt):

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=CONTEXT
    ).derive(shared_secret)


# --------------------------------------------------
# Recipient: Generate ML-KEM key pair
# --------------------------------------------------

with oqs.KeyEncapsulation(ALGORITHM) as alice:

    public_key = alice.generate_keypair()

    # --------------------------------------------------
    # Sender: Establish shared secret
    # --------------------------------------------------

    with oqs.KeyEncapsulation(ALGORITHM) as bob:

        kem_ciphertext, secret_bob = (
            bob.encap_secret(public_key)
        )

    # Generate public cryptographic parameters.
    salt = os.urandom(32)
    nonce = os.urandom(12)

    # Derive the sender's AES-256 key.
    key_bob = derive_key(secret_bob, salt)

    # Encrypt and authenticate the message.
    aes_bob = AESGCM(key_bob)

    associated_data = CONTEXT + kem_ciphertext

    encrypted_data = aes_bob.encrypt(
        nonce,
        MESSAGE,
        associated_data
    )

    # --------------------------------------------------
    # Recipient: Recover shared secret
    # --------------------------------------------------

    secret_alice = alice.decap_secret(
        kem_ciphertext
    )

    # Derive the recipient's AES-256 key.
    key_alice = derive_key(
        secret_alice,
        salt
    )

    # Authenticate and decrypt the message.
    aes_alice = AESGCM(key_alice)

    decrypted_data = aes_alice.decrypt(
        nonce,
        encrypted_data,
        associated_data
    )

    # --------------------------------------------------
    # Functional verification
    # --------------------------------------------------

    print("Algorithm:", ALGORITHM)

    print(
        "Shared secrets match:",
        secrets.compare_digest(
            secret_alice,
            secret_bob
        )
    )

    print(
        "Derived keys match:",
        secrets.compare_digest(
            key_alice,
            key_bob
        )
    )

    print("AES key size:", len(key_bob), "bytes")
    print("KEM ciphertext:", len(kem_ciphertext), "bytes")
    print("Original message:", len(MESSAGE), "bytes")
    print("Encrypted data:", len(encrypted_data), "bytes")

    print(
        "Decrypted message:",
        decrypted_data.decode()
    )

    if decrypted_data != MESSAGE:
        raise RuntimeError("Decryption failed")

    print("Functional test: PASSED")
