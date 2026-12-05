import os
import secrets

import oqs

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def derive_key(secret, salt, context):

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=context
    ).derive(secret)


with oqs.KeyEncapsulation("ML-KEM-768") as alice:

    public_key = alice.generate_keypair()

    with oqs.KeyEncapsulation("ML-KEM-768") as bob:

        ciphertext, shared_secret = (
            bob.encap_secret(public_key)
        )

    recovered_secret = alice.decap_secret(
        ciphertext
    )

salt = os.urandom(32)

key_1 = derive_key(
    shared_secret,
    salt,
    b"PQC-LAB-v1:encryption"
)

key_2 = derive_key(
    shared_secret,
    salt,
    b"PQC-LAB-v1:authentication"
)

key_3 = derive_key(
    shared_secret,
    salt,
    b"PQC-LAB-v1:encryption"
)

key_4 = derive_key(
    shared_secret,
    os.urandom(32),
    b"PQC-LAB-v1:encryption"
)

recipient_key = derive_key(
    recovered_secret,
    salt,
    b"PQC-LAB-v1:encryption"
)

print(
    "Different contexts produce identical keys:",
    secrets.compare_digest(key_1, key_2)
)

print(
    "Identical inputs produce identical keys:",
    secrets.compare_digest(key_1, key_3)
)

print(
    "Different salts produce identical keys:",
    secrets.compare_digest(key_1, key_4)
)

print(
    "Sender and recipient keys match:",
    secrets.compare_digest(key_1, recipient_key)
)
