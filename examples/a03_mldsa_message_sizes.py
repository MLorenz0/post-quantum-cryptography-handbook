import oqs
import os
import time

ALGORITHM = "ML-DSA-65"

MESSAGE_SIZES = [
    16,
    1024,
    32 * 1024,
    1024 * 1024,
    10 * 1024 * 1024
]

print(
    f"{'Message size (B)':>18}"
    f"{'Signature (B)':>16}"
    f"{'Sign (ms)':>12}"
    f"{'Verify (ms)':>14}"
    f"{'Valid':>9}"
)

print("-" * 69)

with oqs.Signature(ALGORITHM) as signer:

    public_key = signer.generate_keypair()

    with oqs.Signature(ALGORITHM) as verifier:

        for size in MESSAGE_SIZES:

            message = os.urandom(size)

            start = time.perf_counter_ns()
            signature = signer.sign(message)
            end = time.perf_counter_ns()

            sign_ms = (end - start) / 1_000_000

            start = time.perf_counter_ns()

            valid = verifier.verify(
                message,
                signature,
                public_key
            )

            end = time.perf_counter_ns()

            verify_ms = (end - start) / 1_000_000

            print(
                f"{size:>18}"
                f"{len(signature):>16}"
                f"{sign_ms:>12.3f}"
                f"{verify_ms:>14.3f}"
                f"{str(valid):>9}"
            )

            if not valid:
                raise RuntimeError(
                    "Signature verification failed"
                )
