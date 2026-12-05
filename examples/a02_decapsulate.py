from pathlib import Path
import hashlib
import oqs

ALGORITHM = "ML-KEM-768"

DIRECTORY = Path("results/mlkem_exchange")

PRIVATE_KEY_FILE = DIRECTORY / "private_key.bin"
CIPHERTEXT_FILE = DIRECTORY / "ciphertext.bin"

private_key = PRIVATE_KEY_FILE.read_bytes()
ciphertext = CIPHERTEXT_FILE.read_bytes()

if len(private_key) != 2400:
    raise ValueError("Invalid private key size")

if len(ciphertext) != 1088:
    raise ValueError("Invalid ciphertext size")

with oqs.KeyEncapsulation(
    ALGORITHM,
    secret_key=private_key
) as recipient:

    shared_secret = recipient.decap_secret(
        ciphertext
    )

    print("Decapsulation completed.")
    print("Shared secret:", len(shared_secret), "bytes")

    # Laboratory-only comparison fingerprint.
    print(
        "Secret fingerprint:",
        hashlib.sha256(shared_secret).hexdigest()
    )
