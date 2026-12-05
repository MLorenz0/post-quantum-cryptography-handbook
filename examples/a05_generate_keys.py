import os
import hashlib

from pathlib import Path

from a05_pqc_crypto import generate_keypair


DIRECTORY = Path("results/pqc_keys")

DIRECTORY.mkdir(
    mode=0o700,
    parents=True,
    exist_ok=True
)

PUBLIC_KEY_FILE = DIRECTORY / "public_key.bin"
PRIVATE_KEY_FILE = DIRECTORY / "private_key.bin"

if PUBLIC_KEY_FILE.exists() or PRIVATE_KEY_FILE.exists():
    raise SystemExit(
        "Key files already exist. "
        "Refusing to overwrite existing keys."
    )

public_key, private_key = generate_keypair()

# Store the private key with restricted permissions.
fd = os.open(
    PRIVATE_KEY_FILE,
    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
    0o600
)

with os.fdopen(fd, "wb") as file:
    file.write(private_key)

# Store the public key.
with PUBLIC_KEY_FILE.open("xb") as file:
    file.write(public_key)

# Display a public key fingerprint.
fingerprint = hashlib.sha256(
    public_key
).hexdigest()

print("ML-KEM-768 key generation completed.")

print("Public key:", PUBLIC_KEY_FILE)
print("Private key:", PRIVATE_KEY_FILE)

print("Public key size:", len(public_key), "bytes")
print("Private key size:", len(private_key), "bytes")

print("Public key SHA-256 fingerprint:")
print(fingerprint)
