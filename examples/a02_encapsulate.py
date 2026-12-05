from pathlib import Path
import hashlib
import oqs

ALGORITHM = "ML-KEM-768"

DIRECTORY = Path("results/mlkem_exchange")

PUBLIC_KEY_FILE = DIRECTORY / "public_key.bin"
CIPHERTEXT_FILE = DIRECTORY / "ciphertext.bin"

public_key = PUBLIC_KEY_FILE.read_bytes()

if len(public_key) != 1184:
    raise ValueError("Invalid public key size")

with oqs.KeyEncapsulation(ALGORITHM) as sender:

    ciphertext, shared_secret = (
        sender.encap_secret(public_key)
    )

    CIPHERTEXT_FILE.write_bytes(ciphertext)

    print("Encapsulation completed.")
    print("Ciphertext:", len(ciphertext), "bytes")
    print("Shared secret:", len(shared_secret), "bytes")

    # Laboratory-only comparison fingerprint.
    print(
        "Secret fingerprint:",
        hashlib.sha256(shared_secret).hexdigest()
    )
