import os
from pathlib import Path
import oqs

ALGORITHM = "ML-KEM-768"

DIRECTORY = Path("results/mlkem_exchange")
DIRECTORY.mkdir(
    mode=0o700,
    parents=True,
    exist_ok=True
)

PUBLIC_KEY_FILE = DIRECTORY / "public_key.bin"
PRIVATE_KEY_FILE = DIRECTORY / "private_key.bin"

with oqs.KeyEncapsulation(ALGORITHM) as recipient:

    public_key = recipient.generate_keypair()
    private_key = recipient.export_secret_key()

    # Create a private key file with restricted
    # permissions and prevent accidental overwrite.
    fd = os.open(
        PRIVATE_KEY_FILE,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600
    )

    with os.fdopen(fd, "wb") as file:
        file.write(private_key)

    PUBLIC_KEY_FILE.write_bytes(public_key)

    print("Algorithm:", ALGORITHM)
    print("Public key:", len(public_key), "bytes")
    print("Private key:", len(private_key), "bytes")
    print("Key generation completed.")
