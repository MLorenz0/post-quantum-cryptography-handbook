from cryptography.exceptions import InvalidSignature

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey
)

from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    PrivateFormat,
    NoEncryption
)


MESSAGE = b"Industrial firmware version 1"


private_key = Ed25519PrivateKey.generate()

public_key = private_key.public_key()

public_bytes = public_key.public_bytes(
    Encoding.Raw,
    PublicFormat.Raw
)

private_bytes = private_key.private_bytes(
    Encoding.Raw,
    PrivateFormat.Raw,
    NoEncryption()
)

signature = private_key.sign(MESSAGE)

print("Algorithm: Ed25519")

print("Private key seed:", len(private_bytes), "bytes")

print("Public key:", len(public_bytes), "bytes")

print("Signature:", len(signature), "bytes")


# Verify the original message.

public_key.verify(
    signature,
    MESSAGE
)

print("Original message: ACCEPTED")


# Verify a modified message.

modified_message = b"Industrial firmware version 2"

try:

    public_key.verify(
        signature,
        modified_message
    )

except InvalidSignature:

    print("Modified message: REJECTED")

else:

    raise RuntimeError(
        "Modified message was incorrectly accepted"
    )


print("Functional test: PASSED")
