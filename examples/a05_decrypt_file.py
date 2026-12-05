import argparse
import os

from pathlib import Path

from cryptography.exceptions import InvalidTag

from a05_pqc_crypto import (
    decrypt,
    PRIVATE_KEY_SIZE,
    MAX_PLAINTEXT_SIZE,
    PACKAGE_OVERHEAD
)


parser = argparse.ArgumentParser(
    description="Post-quantum file decryption"
)

parser.add_argument(
    "input_file",
    type=Path
)

parser.add_argument(
    "output_file",
    type=Path
)

parser.add_argument(
    "--private-key",
    type=Path,
    default=Path(
        "results/pqc_keys/private_key.bin"
    )
)

args = parser.parse_args()

if args.output_file.exists():
    parser.error("Output file already exists")

# Read the private decapsulation key.
with args.private_key.open("rb") as file:
    private_key = file.read(
        PRIVATE_KEY_SIZE + 1
    )

if len(private_key) != PRIVATE_KEY_SIZE:
    parser.error("Invalid private key size")

# Read the encrypted package.
maximum_size = (
    MAX_PLAINTEXT_SIZE + PACKAGE_OVERHEAD
)

with args.input_file.open("rb") as file:
    package = file.read(maximum_size + 1)

if len(package) > maximum_size:
    parser.error("Encrypted package exceeds size limit")

# Authenticate and decrypt before creating output.
try:

    plaintext = decrypt(
        package,
        private_key
    )

except (InvalidTag, ValueError, RuntimeError):

    raise SystemExit(
        "Decryption failed. "
        "Invalid package or cryptographic key."
    )

# Create the output file only after authentication.
fd = os.open(
    args.output_file,
    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
    0o600
)

with os.fdopen(fd, "wb") as file:
    file.write(plaintext)

print("Decryption completed.")
print("Input file:", args.input_file)
print("Output file:", args.output_file)
print("Recovered size:", len(plaintext), "bytes")
