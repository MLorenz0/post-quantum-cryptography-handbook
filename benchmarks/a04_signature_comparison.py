import time
import statistics

import oqs

ALGORITHMS = [
    "ML-DSA-65",
    "SLH_DSA_PURE_SHA2_192S",
    "SLH_DSA_PURE_SHA2_192F",
    "SLH_DSA_PURE_SHAKE_192S",
    "SLH_DSA_PURE_SHAKE_192F"
]

ITERATIONS = 20
WARMUP = 2

MESSAGE = b"A" * 1024

enabled = set(
    oqs.get_enabled_sig_mechanisms()
)

print(
    f"{'Algorithm':<30}"
    f"{'Public key':>12}"
    f"{'Signature':>12}"
    f"{'Sign (ms)':>12}"
    f"{'Verify (ms)':>14}"
)

print("-" * 80)

for algorithm in ALGORITHMS:

    if algorithm not in enabled:
        print(f"{algorithm:<30} NOT AVAILABLE")
        continue

    sign_times = []
    verify_times = []

    with oqs.Signature(algorithm) as signer:

        public_key = signer.generate_keypair()

        with oqs.Signature(algorithm) as verifier:

            for iteration in range(
                WARMUP + ITERATIONS
            ):

                start = time.perf_counter_ns()

                signature = signer.sign(MESSAGE)

                end = time.perf_counter_ns()

                sign_ms = (
                    end - start
                ) / 1_000_000

                start = time.perf_counter_ns()

                valid = verifier.verify(
                    MESSAGE,
                    signature,
                    public_key
                )

                end = time.perf_counter_ns()

                verify_ms = (
                    end - start
                ) / 1_000_000

                if not valid:
                    raise RuntimeError(
                        f"Verification failed: {algorithm}"
                    )

                if iteration >= WARMUP:
                    sign_times.append(sign_ms)
                    verify_times.append(verify_ms)

    print(
        f"{algorithm:<30}"
        f"{len(public_key):>12}"
        f"{len(signature):>12}"
        f"{statistics.mean(sign_times):>12.3f}"
        f"{statistics.mean(verify_times):>14.3f}"
    )
