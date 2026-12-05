from pathlib import Path
import oqs

ALGORITHM = "ML-DSA-65"

DIRECTORY = Path("results/mldsa_exchange")

PUBLIC_KEY_FILE = DIRECTORY / "public_key.bin"
MESSAGE_FILE = DIRECTORY / "message.bin"
SIGNATURE_FILE = DIRECTORY / "signature.bin"

public_key = PUBLIC_KEY_FILE.read_bytes()
message = MESSAGE_FILE.read_bytes()
signature = SIGNATURE_FILE.read_bytes()

if len(public_key) != 1952:
    raise ValueError("Invalid public key size")

if len(signature) != 3309:
    raise ValueError("Invalid signature size")

with oqs.Signature(ALGORITHM) as verifier:

    valid = verifier.verify(
        message,
        signature,
        public_key
    )

print("Algorithm:", ALGORITHM)
print("Signature valid:", valid)

if valid:
    print("Message accepted:", message.decode())
else:
    raise SystemExit("Message rejected")
