import argparse

from pathlib import Path

from a05_pqc_crypto import (
    encrypt,
    PUBLIC_KEY_SIZE,
    MAX_PLAINTEXT_SIZE
)


parser = argparse.ArgumentParser(
    description="Post-quantum file encryption"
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
    "--public-key",
    type=Path,
    default=Path(
        "results/pqc_keys/public_key.bin"
    )
)

args = parser.parse_args()

if args.output_file.exists():
    parser.error("Output file already exists")

# Read the recipient's public key.
with args.public_key.open("rb") as file:
    public_key = file.read(PUBLIC_KEY_SIZE + 1)

if len(public_key) != PUBLIC_KEY_SIZE:
    parser.error("Invalid public key size")

# Read the application data with a size limit.
with args.input_file.open("rb") as file:
    plaintext = file.read(
        MAX_PLAINTEXT_SIZE + 1
    )

if len(plaintext) > MAX_PLAINTEXT_SIZE:
    parser.error("Input file exceeds size limit")

# Encrypt the file contents.
package = encrypt(
    plaintext,
    public_key
)

# Prevent accidental overwrite.
with args.output_file.open("xb") as file:
    file.write(package)

print("Encryption completed.")
print("Input file:", args.input_file)
print("Output file:", args.output_file)
print("Original size:", len(plaintext), "bytes")
print("Encrypted size:", len(package), "bytes")

print(
    "Cryptographic overhead:",
    len(package) - len(plaintext),
    "bytes"
)

