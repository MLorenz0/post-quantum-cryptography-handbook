from cryptography.exceptions import InvalidTag

from a05_pqc_crypto import (
    generate_keypair,
    encrypt,
    decrypt,
    HEADER_SIZE,
    KEM_CIPHERTEXT_SIZE,
    SALT_SIZE,
    AAD_SIZE
)


MESSAGE = b"Confidential industrial configuration"


def modify_byte(data, offset):

    modified = bytearray(data)

    modified[offset] ^= 0x01

    return bytes(modified)


# Generate the legitimate recipient's key pair.
public_key, private_key = generate_keypair()

# Generate an independent, incorrect private key.
_, wrong_private_key = generate_keypair()

# Encrypt the original message.
package = encrypt(
    MESSAGE,
    public_key
)

# Determine the offsets of individual fields.
kem_offset = HEADER_SIZE

salt_offset = (
    kem_offset + KEM_CIPHERTEXT_SIZE
)

nonce_offset = (
    salt_offset + SALT_SIZE
)

encrypted_data_offset = AAD_SIZE

tests = [
    (
        "Original package",
        package,
        private_key,
        True
    ),
    (
        "Modified header",
        modify_byte(package, 0),
        private_key,
        False
    ),
    (
        "Modified ML-KEM ciphertext",
        modify_byte(package, kem_offset),
        private_key,
        False
    ),
    (
        "Modified HKDF salt",
        modify_byte(package, salt_offset),
        private_key,
        False
    ),
    (
        "Modified AES-GCM nonce",
        modify_byte(package, nonce_offset),
        private_key,
        False
    ),
    (
        "Modified encrypted data",
        modify_byte(
            package,
            encrypted_data_offset
        ),
        private_key,
        False
    ),
    (
        "Modified authentication tag",
        modify_byte(package, -1),
        private_key,
        False
    ),
    (
        "Truncated package",
        package[:-1],
        private_key,
        False
    ),
    (
        "Incorrect private key",
        package,
        wrong_private_key,
        False
    )
]

for description, data, key, expected in tests:

    try:

        plaintext = decrypt(data, key)

        accepted = True

        if plaintext != MESSAGE:
            raise AssertionError(
                "Unexpected plaintext accepted"
            )

    except InvalidTag:

        accepted = False

    except ValueError:

        accepted = False

    result = (
        "PASS"
        if accepted == expected
        else "FAIL"
    )

    print(
        f"{description:<32}"
        f"Accepted: {str(accepted):<6}"
        f"Test: {result}"
    )

    if accepted != expected:
        raise RuntimeError(
            f"Unexpected result: {description}"
        )
