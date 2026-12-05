import hashlib

from a06_hybrid_crypto import (
    generate_keypair,
    encrypt,
    decrypt,
    PACKAGE_OVERHEAD
)


MESSAGE = b"Confidential industrial configuration"

public_bundle, private_bundle = generate_keypair()

package = encrypt(
    MESSAGE,
    public_bundle
)

recovered = decrypt(
    package,
    public_bundle,
    private_bundle
)

print("Cryptographic suite:")
print("X25519 + ML-KEM-768 + HKDF + AES-256-GCM")

print("Public key bundle:", len(public_bundle), "bytes")

print("Private key bundle:", len(private_bundle), "bytes")

print("Original message:", len(MESSAGE), "bytes")

print("Encrypted package:", len(package), "bytes")

print(
    "Cryptographic overhead:",
    len(package) - len(MESSAGE),
    "bytes"
)

print("Recovered message:", recovered.decode())

print(
    "Original SHA-256:",
    hashlib.sha256(MESSAGE).hexdigest()
)

print(
    "Recovered SHA-256:",
    hashlib.sha256(recovered).hexdigest()
)

assert recovered == MESSAGE

assert len(package) == (
    len(MESSAGE) + PACKAGE_OVERHEAD
)

print("Functional test: PASSED")
