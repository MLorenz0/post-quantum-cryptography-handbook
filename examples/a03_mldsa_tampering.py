import oqs

ALGORITHM = "ML-DSA-65"

message = b"Maximum motor speed: 1500 RPM"

modified_message = (
    b"Maximum motor speed: 3000 RPM"
)

# Generate the legitimate key pair.
with oqs.Signature(ALGORITHM) as signer:

    public_key = signer.generate_keypair()
    signature = signer.sign(message)

# Generate an independent, unauthorised key pair.
with oqs.Signature(ALGORITHM) as attacker:

    attacker_public_key = (
        attacker.generate_keypair()
    )

    attacker_signature = attacker.sign(
        modified_message
    )

# Modify one bit of the original signature.
modified_signature = bytearray(signature)
modified_signature[0] ^= 0x01
modified_signature = bytes(modified_signature)

tests = [
    (
        "Original message and signature",
        message,
        signature,
        public_key,
        True
    ),
    (
        "Modified message",
        modified_message,
        signature,
        public_key,
        False
    ),
    (
        "Modified signature",
        message,
        modified_signature,
        public_key,
        False
    ),
    (
        "Incorrect public key",
        message,
        signature,
        attacker_public_key,
        False
    ),
    (
        "Unauthorised signature",
        modified_message,
        attacker_signature,
        public_key,
        False
    ),
    (
        "Unauthorised signature with substituted key",
        modified_message,
        attacker_signature,
        attacker_public_key,
        True
    )
]

with oqs.Signature(ALGORITHM) as verifier:

    for description, msg, sig, key, expected in tests:

        valid = verifier.verify(msg, sig, key)

        result = "PASS" if valid == expected else "FAIL"

        print(
            f"{description:<45}"
            f"Valid: {str(valid):<6}"
            f"Test: {result}"
        )

        if valid != expected:
            raise RuntimeError(
                f"Unexpected result: {description}"
            )
