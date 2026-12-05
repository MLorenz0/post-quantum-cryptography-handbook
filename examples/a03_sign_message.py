from pathlib import Path
import oqs

ALGORITHM = "ML-DSA-65"

DIRECTORY = Path("results/mldsa_exchange")

PRIVATE_KEY_FILE = DIRECTORY / "private_key.bin"
MESSAGE_FILE = DIRECTORY / "message.bin"
SIGNATURE_FILE = DIRECTORY / "signature.bin"

message = b"Authorised industrial configuration"

private_key = PRIVATE_KEY_FILE.read_bytes()

if len(private_key) != 4032:
    raise ValueError("Invalid private key size")

# Import the existing private signing key.
with oqs.Signature(
    ALGORITHM,
    secret_key=private_key
) as signer:

    signature = signer.sign(message)

MESSAGE_FILE.write_bytes(message)
SIGNATURE_FILE.write_bytes(signature)

print("Message:", message.decode())
print("Signature size:", len(signature), "bytes")
print("Message signing completed.")
