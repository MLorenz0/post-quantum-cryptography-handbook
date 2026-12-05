import secrets

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey
)

from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat
)


# Generate Alice's key pair.
alice_private = X25519PrivateKey.generate()

alice_public = alice_private.public_key().public_bytes(
    Encoding.Raw,
    PublicFormat.Raw
)

# Generate Bob's key pair.
bob_private = X25519PrivateKey.generate()

bob_public = bob_private.public_key().public_bytes(
    Encoding.Raw,
    PublicFormat.Raw
)

# Simulate public key exchange.
alice_received_public = X25519PublicKey.from_public_bytes(
    bob_public
)

bob_received_public = X25519PublicKey.from_public_bytes(
    alice_public
)

# Independently calculate shared secrets.
alice_secret = alice_private.exchange(
    alice_received_public
)

bob_secret = bob_private.exchange(
    bob_received_public
)

match = secrets.compare_digest(
    alice_secret,
    bob_secret
)

print("Algorithm: X25519")

print("Alice public key:", len(alice_public), "bytes")
print("Bob public key:", len(bob_public), "bytes")

print("Alice shared secret:", len(alice_secret), "bytes")
print("Bob shared secret:", len(bob_secret), "bytes")

print("Shared secrets match:", match)

if not match:
    raise RuntimeError("Key agreement failed")

print("Functional test: PASSED")
