import os
import struct
import hashlib
import secrets

import oqs

from cryptography.hazmat.primitives import hashes

from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey
)

from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    PrivateFormat,
    NoEncryption
)


ALGORITHM = "ML-KEM-768"

MAGIC = b"PQCH"
VERSION = 1
SUITE = 1

CONTEXT = b"PQC-LAB-A06-HYBRID-v1"

X25519_PUBLIC_SIZE = 32
X25519_PRIVATE_SIZE = 32

KEM_PUBLIC_SIZE = 1184
KEM_PRIVATE_SIZE = 2400
KEM_CIPHERTEXT_SIZE = 1088

PUBLIC_BUNDLE_SIZE = (
    X25519_PUBLIC_SIZE + KEM_PUBLIC_SIZE
)

PRIVATE_BUNDLE_SIZE = (
    X25519_PRIVATE_SIZE + KEM_PRIVATE_SIZE
)

SALT_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16

MAX_PLAINTEXT_SIZE = 64 * 1024 * 1024

HEADER = struct.Struct(">4sBBQ")
HEADER_SIZE = HEADER.size

AAD_SIZE = (
    HEADER_SIZE
    + X25519_PUBLIC_SIZE
    + KEM_CIPHERTEXT_SIZE
    + SALT_SIZE
    + NONCE_SIZE
)

PACKAGE_OVERHEAD = AAD_SIZE + TAG_SIZE


# --------------------------------------------------
# X25519 helper functions
# --------------------------------------------------

def export_public_key(private_key):

    return private_key.public_key().public_bytes(
        Encoding.Raw,
        PublicFormat.Raw
    )


def export_private_key(private_key):

    return private_key.private_bytes(
        Encoding.Raw,
        PrivateFormat.Raw,
        NoEncryption()
    )


def x25519_exchange(private_key, peer_public):

    if len(peer_public) != X25519_PUBLIC_SIZE:
        raise ValueError("Invalid X25519 public key")

    secret = private_key.exchange(
        X25519PublicKey.from_public_bytes(
            peer_public
        )
    )

    # Reject an all-zero shared secret.
    # Some cryptographic backends already reject it.
    if secrets.compare_digest(secret, bytes(32)):
        raise ValueError("Invalid X25519 shared secret")

    return secret


# --------------------------------------------------
# Hybrid key derivation
# --------------------------------------------------

def derive_hybrid_key(
    classical_secret,
    pqc_secret,
    salt,
    public_bundle,
    aad
):

    if len(classical_secret) != 32:
        raise ValueError("Invalid classical secret")

    if len(pqc_secret) != 32:
        raise ValueError("Invalid PQC secret")

    if len(public_bundle) != PUBLIC_BUNDLE_SIZE:
        raise ValueError("Invalid public key bundle")

    combined_secret = (
        classical_secret + pqc_secret
    )

    transcript_hash = hashlib.sha256(
        public_bundle + aad
    ).digest()

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=CONTEXT + transcript_hash
    ).derive(combined_secret)


# --------------------------------------------------
# Hybrid recipient key generation
# --------------------------------------------------

def generate_keypair():

    x_private = X25519PrivateKey.generate()

    x_public_bytes = export_public_key(x_private)

    x_private_bytes = export_private_key(x_private)

    with oqs.KeyEncapsulation(ALGORITHM) as kem:

        kem_public = kem.generate_keypair()

        kem_private = kem.export_secret_key()

    if len(kem_public) != KEM_PUBLIC_SIZE:
        raise RuntimeError("Unexpected KEM public key size")

    if len(kem_private) != KEM_PRIVATE_SIZE:
        raise RuntimeError("Unexpected KEM private key size")

    public_bundle = (
        x_public_bytes + kem_public
    )

    private_bundle = (
        x_private_bytes + kem_private
    )

    return public_bundle, private_bundle


# --------------------------------------------------
# Hybrid encryption
# --------------------------------------------------

def encrypt(plaintext, public_bundle):

    if len(public_bundle) != PUBLIC_BUNDLE_SIZE:
        raise ValueError("Invalid public key bundle")

    if len(plaintext) > MAX_PLAINTEXT_SIZE:
        raise ValueError("Plaintext exceeds size limit")

    recipient_x_public = public_bundle[:32]

    recipient_kem_public = public_bundle[32:]

    # Generate a fresh ephemeral X25519 key pair.
    sender_x_private = X25519PrivateKey.generate()

    sender_x_public = export_public_key(
        sender_x_private
    )

    # Establish the classical shared secret.
    classical_secret = x25519_exchange(
        sender_x_private,
        recipient_x_public
    )

    # Establish the post-quantum shared secret.
    with oqs.KeyEncapsulation(ALGORITHM) as kem:

        kem_ciphertext, pqc_secret = (
            kem.encap_secret(recipient_kem_public)
        )

    if len(kem_ciphertext) != KEM_CIPHERTEXT_SIZE:
        raise RuntimeError("Unexpected KEM ciphertext size")

    salt = os.urandom(SALT_SIZE)

    nonce = os.urandom(NONCE_SIZE)

    header = HEADER.pack(
        MAGIC,
        VERSION,
        SUITE,
        len(plaintext)
    )

    aad = (
        header
        + sender_x_public
        + kem_ciphertext
        + salt
        + nonce
    )

    key = derive_hybrid_key(
        classical_secret,
        pqc_secret,
        salt,
        public_bundle,
        aad
    )

    encrypted_data = AESGCM(key).encrypt(
        nonce,
        plaintext,
        aad
    )

    return aad + encrypted_data


# --------------------------------------------------
# Hybrid decryption
# --------------------------------------------------

def decrypt(
    package,
    public_bundle,
    private_bundle
):

    if len(public_bundle) != PUBLIC_BUNDLE_SIZE:
        raise ValueError("Invalid public key bundle")

    if len(private_bundle) != PRIVATE_BUNDLE_SIZE:
        raise ValueError("Invalid private key bundle")

    if len(package) < PACKAGE_OVERHEAD:
        raise ValueError("Package is too short")

    if len(package) > (
        MAX_PLAINTEXT_SIZE + PACKAGE_OVERHEAD
    ):
        raise ValueError("Package exceeds size limit")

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

    if len(package) != (
        plaintext_length + PACKAGE_OVERHEAD
    ):
        raise ValueError("Invalid package length")

    # Extract the sender's ephemeral X25519 public key.
    offset = HEADER_SIZE

    sender_x_public = package[
        offset:offset + X25519_PUBLIC_SIZE
    ]

    offset += X25519_PUBLIC_SIZE

    # Extract the ML-KEM ciphertext.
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

    aad = package[:offset]

    encrypted_data = package[offset:]

    # Recover the recipient's private keys.
    recipient_x_private = (
        X25519PrivateKey.from_private_bytes(
            private_bundle[:32]
        )
    )

    recipient_kem_private = private_bundle[32:]

    # Check consistency of the X25519 key pair.
    if not secrets.compare_digest(
        export_public_key(recipient_x_private),
        public_bundle[:32]
    ):
        raise ValueError("Inconsistent X25519 key pair")

    # Recover the classical shared secret.
    classical_secret = x25519_exchange(
        recipient_x_private,
        sender_x_public
    )

    # Recover the post-quantum shared secret.
    with oqs.KeyEncapsulation(
        ALGORITHM,
        secret_key=recipient_kem_private
    ) as kem:

        pqc_secret = kem.decap_secret(
            kem_ciphertext
        )

    # Derive the hybrid symmetric key.
    key = derive_hybrid_key(
        classical_secret,
        pqc_secret,
        salt,
        public_bundle,
        aad
    )

    # Authenticate and decrypt the application data.
    plaintext = AESGCM(key).decrypt(
        nonce,
        encrypted_data,
        aad
    )

    if len(plaintext) != plaintext_length:
        raise ValueError("Invalid decrypted length")

    return plaintext
