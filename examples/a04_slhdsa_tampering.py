import oqs

ALGORITHM = "SLH_DSA_PURE_SHA2_128S"

message = b"Firmware version 1.0"
modified_message = b"Firmware version 2.0"

with oqs.Signature(ALGORITHM) as signer:

    public_key = signer.generate_keypair()
    signature = signer.sign(message)

# Generate an independent verification key.
with oqs.Signature(ALGORITHM) as other_signer:

    other_public_key = (
        other_signer.generate_keypair()
    )

# Modify one bit of the signature.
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
        other_public_key,
        False
    )
]

with oqs.Signature(ALGORITHM) as verifier:

    for description, msg, sig, key, expected in tests:

        valid = verifier.verify(msg, sig, key)

        result = (
            "PASS" if valid == expected
            else "FAIL"
        )

        print(
            f"{description:<35}"
            f"Valid: {str(valid):<6}"
            f"Test: {result}"
        )

        if valid != expected:
            raise RuntimeError(
                f"Unexpected result: {description}"
            )
