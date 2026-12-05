import csv
import math
import os
import statistics
import time

from pathlib import Path

import oqs

ALGORITHMS = [
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87"
]

ITERATIONS = 1000
WARMUP = 20

MESSAGE = os.urandom(1024)

OUTPUT_FILE = Path(
    "results/mldsa_benchmark.csv"
)

results = []


def calculate_statistics(samples):

    ordered = sorted(samples)

    p95_index = math.ceil(
        0.95 * len(ordered)
    ) - 1

    return {
        "mean_us": statistics.mean(samples),
        "median_us": statistics.median(samples),
        "stdev_us": statistics.pstdev(samples),
        "p95_us": ordered[p95_index],
        "min_us": min(samples),
        "max_us": max(samples)
    }


for algorithm in ALGORITHMS:

    print("Benchmarking:", algorithm)

    measurements = {
        "KeyGen": [],
        "Sign": [],
        "Verify": []
    }

    for iteration in range(
        WARMUP + ITERATIONS
    ):

        with oqs.Signature(algorithm) as signer:

            with oqs.Signature(
                algorithm
            ) as verifier:

                # Measure key generation.
                start = time.perf_counter_ns()

                public_key = (
                    signer.generate_keypair()
                )

                end = time.perf_counter_ns()

                keygen_us = (end - start) / 1000

                # Measure signature generation.
                start = time.perf_counter_ns()

                signature = signer.sign(MESSAGE)

                end = time.perf_counter_ns()

                sign_us = (end - start) / 1000

                # Measure signature verification.
                start = time.perf_counter_ns()

                valid = verifier.verify(
                    MESSAGE,
                    signature,
                    public_key
                )

                end = time.perf_counter_ns()

                verify_us = (end - start) / 1000

                if not valid:
                    raise RuntimeError(
                        "Signature verification failed"
                    )

                # Exclude warm-up measurements.
                if iteration >= WARMUP:

                    measurements["KeyGen"].append(
                        keygen_us
                    )

                    measurements["Sign"].append(
                        sign_us
                    )

                    measurements["Verify"].append(
                        verify_us
                    )

    for operation, samples in measurements.items():

        row = {
            "algorithm": algorithm,
            "operation": operation,
            "message_bytes": len(MESSAGE),
            "iterations": ITERATIONS
        }

        row.update(
            calculate_statistics(samples)
        )

        results.append(row)

        print(
            f"  {operation:<8}"
            f"Mean: {row['mean_us']:>10.2f} us"
            f"  P95: {row['p95_us']:>10.2f} us"
        )


# Export benchmark results.
OUTPUT_FILE.parent.mkdir(
    parents=True,
    exist_ok=True
)

with OUTPUT_FILE.open(
    "w",
    newline=""
) as file:

    writer = csv.DictWriter(
        file,
        fieldnames=list(results[0].keys())
    )

    writer.writeheader()
    writer.writerows(results)

print("\nResults saved to:", OUTPUT_FILE)
