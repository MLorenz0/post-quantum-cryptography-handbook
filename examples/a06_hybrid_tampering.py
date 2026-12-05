from cryptography.exceptions import InvalidTag

from a06_hybrid_crypto import (
    generate_keypair,
    encrypt,
    decrypt,
    HEADER_SIZE,
    X25519_PUBLIC_SIZE,
    KEM_CIPHERTEXT_SIZE,
    SALT_SIZE,
    AAD_SIZE
)


MESSAGE = b"Confidential industrial configuration"


def modify_byte(data, offset):

    modified = bytearray(data)

    modified[offset] ^= 0x01

    return bytes(modified)


def replace_field(data, offset, replacement):

    return (
        data[:offset]
        + replacement
        + data[offset + len(replacement):]
    )


public_bundle, private_bundle = generate_keypair()

other_public, other_private = generate_keypair()

package = encrypt(
    MESSAGE,
    public_bundle
)

x25519_offset = HEADER_SIZE

kem_offset = (
    x25519_offset + X25519_PUBLIC_SIZE
)

salt_offset = (
    kem_offset + KEM_CIPHERTEXT_SIZE
)

nonce_offset = (
    salt_offset + SALT_SIZE
)

tests = [
    (
        "Original package",
        package,
        public_bundle,
        private_bundle,
        True
    ),
    (
        "Modified header",
        modify_byte(package, 0),
        public_bundle,
        private_bundle,
        False
    ),
    (
        "Modified X25519 public key",
        modify_byte(package, x25519_offset),
        public_bundle,
        private_bundle,
        False
    ),
    (
        "All-zero X25519 public key",
        replace_field(
            package,
            x25519_offset,
            bytes(32)
        ),
        public_bundle,
        private_bundle,
        False
    ),
    (
        "Modified ML-KEM ciphertext",
        modify_byte(package, kem_offset),
        public_bundle,
        private_bundle,
        False
    ),
    (
        "Modified HKDF salt",
        modify_byte(package, salt_offset),
        public_bundle,
        private_bundle,
        False
    ),
    (
        "Modified AES-GCM nonce",
        modify_byte(package, nonce_offset),
        public_bundle,
        private_bundle,
        False
    ),
    (
        "Modified encrypted data",
        modify_byte(package, AAD_SIZE),
        public_bundle,
        private_bundle,
        False
    ),
    (
        "Modified authentication tag",
        modify_byte(package, -1),
        public_bundle,
        private_bundle,
        False
    ),
    (
        "Truncated package",
        package[:-1],
        public_bundle,
        private_bundle,
        False
    ),
    (
        "Incorrect recipient key pair",
        package,
        other_public,
        other_private,
        False
    ),
    (
        "Incorrect ML-KEM private key",
        package,
        public_bundle,
        private_bundle[:32] + other_private[32:],
        False
    ),
    (
        "Incorrect public key bundle",
        package,
        other_public,
        private_bundle,
        False
    )
]

for description, data, pub, priv, expected in tests:

    try:

        plaintext = decrypt(data, pub, priv)

        accepted = True

        if plaintext != MESSAGE:
            raise AssertionError(
                "Unexpected plaintext accepted"
            )

    except (InvalidTag, ValueError):

        accepted = False

    result = (
        "PASS"
        if accepted == expected
        else "FAIL"
    )

    print(
        f"{description:<36}"
        f"Accepted: {str(accepted):<6}"
        f"Test: {result}"
    )

    if accepted != expected:
        raise RuntimeError(
            f"Unexpected result: {description}"
        )
