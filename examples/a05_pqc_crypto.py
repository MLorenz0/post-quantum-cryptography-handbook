import os
import struct
import hashlib

import oqs

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# --------------------------------------------------
# Cryptographic suite configuration
# --------------------------------------------------

ALGORITHM = "ML-KEM-768"

MAGIC = b"PQCE"
VERSION = 1
SUITE = 1

CONTEXT = b"PQC-LAB-A05-PACKAGE-v1"

PUBLIC_KEY_SIZE = 1184
PRIVATE_KEY_SIZE = 2400
KEM_CIPHERTEXT_SIZE = 1088

SALT_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16
AES_KEY_SIZE = 32

# Laboratory resource limit.
MAX_PLAINTEXT_SIZE = 64 * 1024 * 1024

# Big-endian binary header:
# 4-byte magic identifier
# 1-byte version
# 1-byte cryptographic suite
# 8-byte plaintext length

HEADER = struct.Struct(">4sBBQ")

HEADER_SIZE = HEADER.size

AAD_SIZE = (
    HEADER_SIZE
    + KEM_CIPHERTEXT_SIZE
    + SALT_SIZE
    + NONCE_SIZE
)

PACKAGE_OVERHEAD = AAD_SIZE + TAG_SIZE


# --------------------------------------------------
# Key derivation
# --------------------------------------------------

def derive_key(shared_secret, salt, aad):

    # Bind the derived key to the package context.
    context_hash = hashlib.sha256(aad).digest()

    return HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE,
        salt=salt,
        info=CONTEXT + context_hash
    ).derive(shared_secret)


# --------------------------------------------------
# Key generation
# --------------------------------------------------

def generate_keypair():

    with oqs.KeyEncapsulation(ALGORITHM) as recipient:

        public_key = recipient.generate_keypair()

        private_key = recipient.export_secret_key()

    if len(public_key) != PUBLIC_KEY_SIZE:
        raise RuntimeError("Unexpected public key size")

    if len(private_key) != PRIVATE_KEY_SIZE:
        raise RuntimeError("Unexpected private key size")

    return public_key, private_key


# --------------------------------------------------
# Encryption
# --------------------------------------------------

def encrypt(plaintext, public_key):

    if len(public_key) != PUBLIC_KEY_SIZE:
        raise ValueError("Invalid public key size")

    if len(plaintext) > MAX_PLAINTEXT_SIZE:
        raise ValueError("Plaintext exceeds size limit")

    # Establish a fresh shared secret.
    with oqs.KeyEncapsulation(ALGORITHM) as sender:

        kem_ciphertext, shared_secret = (
            sender.encap_secret(public_key)
        )

    if len(kem_ciphertext) != KEM_CIPHERTEXT_SIZE:
        raise RuntimeError("Unexpected ciphertext size")

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    # Construct the binary package header.
    header = HEADER.pack(
        MAGIC,
        VERSION,
        SUITE,
        len(plaintext)
    )

    # Authenticate the complete package metadata.
    aad = (
        header
        + kem_ciphertext
        + salt
        + nonce
    )

    # Derive the symmetric encryption key.
    key = derive_key(
        shared_secret,
        salt,
        aad
    )

    # Encrypt and authenticate the application data.
    encrypted_data = AESGCM(key).encrypt(
        nonce,
        plaintext,
        aad
    )

    # Construct the complete binary package.
    return aad + encrypted_data


# --------------------------------------------------
# Decryption
# --------------------------------------------------

def decrypt(package, private_key):

    if len(private_key) != PRIVATE_KEY_SIZE:
        raise ValueError("Invalid private key size")

    if len(package) < PACKAGE_OVERHEAD:
        raise ValueError("Package is too short")

    if len(package) > (
        MAX_PLAINTEXT_SIZE + PACKAGE_OVERHEAD
    ):
        raise ValueError("Package exceeds size limit")

    # Parse the fixed header.
    magic, version, suite, plaintext_length = (
        HEADER.unpack_from(package)
    )

    if magic != MAGIC:
        raise ValueError("Invalid package identifier")

    if version != VERSION:
        raise ValueError("Unsupported package version")

    if suite != SUITE:
        raise ValueError("Unsupported cryptographic suite")

    if plaintext_length > MAX_PLAINTEXT_SIZE:
        raise ValueError("Invalid plaintext length")

    expected_size = (
        plaintext_length + PACKAGE_OVERHEAD
    )

    if len(package) != expected_size:
        raise ValueError("Invalid package length")

    # Extract the ML-KEM ciphertext.
    offset = HEADER_SIZE

    kem_ciphertext = package[
        offset:offset + KEM_CIPHERTEXT_SIZE
    ]

    offset += KEM_CIPHERTEXT_SIZE

    # Extract the HKDF salt.
    salt = package[
        offset:offset + SALT_SIZE
    ]

    offset += SALT_SIZE

    # Extract the AES-GCM nonce.
    nonce = package[
        offset:offset + NONCE_SIZE
    ]

    offset += NONCE_SIZE

    # Recover authenticated metadata and encrypted data.
    aad = package[:offset]
    encrypted_data = package[offset:]

    # Recover the ML-KEM shared secret.
    with oqs.KeyEncapsulation(
        ALGORITHM,
        secret_key=private_key
    ) as recipient:

        shared_secret = recipient.decap_secret(
            kem_ciphertext
        )

    # Derive the symmetric decryption key.
    key = derive_key(
        shared_secret,
        salt,
        aad
    )

    # Authenticate and decrypt.
    #
    # AESGCM raises InvalidTag if authentication fails.
    plaintext = AESGCM(key).decrypt(
        nonce,
        encrypted_data,
        aad
    )

    if len(plaintext) != plaintext_length:
        raise ValueError("Invalid decrypted length")

    return plaintext
