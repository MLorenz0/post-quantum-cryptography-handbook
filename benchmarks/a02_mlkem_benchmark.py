import csv
import math
import statistics
import time
import secrets
from pathlib import Path

import oqs

ALGORITHMS = [
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024"
]

ITERATIONS = 1000
WARMUP = 20

OUTPUT_FILE = Path(
    "results/mlkem_benchmark.csv"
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
        "Encaps": [],
        "Decaps": []
    }

    for iteration in range(
        WARMUP + ITERATIONS
    ):

        with oqs.KeyEncapsulation(
            algorithm
        ) as alice:

            with oqs.KeyEncapsulation(
                algorithm
            ) as bob:

                # Measure key generation.
                start = time.perf_counter_ns()

                public_key = (
                    alice.generate_keypair()
                )

                end = time.perf_counter_ns()

                keygen_us = (end - start) / 1000

                # Measure encapsulation.
                start = time.perf_counter_ns()

                ciphertext, secret_bob = (
                    bob.encap_secret(public_key)
                )

                end = time.perf_counter_ns()

                encaps_us = (end - start) / 1000

                # Measure decapsulation.
                start = time.perf_counter_ns()

                secret_alice = alice.decap_secret(
                    ciphertext
                )

                end = time.perf_counter_ns()

                decaps_us = (end - start) / 1000

                # Functional verification outside
                # the measured operations.
                if not secrets.compare_digest(
                    secret_alice,
                    secret_bob
                ):
                    raise RuntimeError(
                        "Shared secret mismatch"
                    )

                # Exclude warm-up measurements.
                if iteration >= WARMUP:

                    measurements["KeyGen"].append(
                        keygen_us
                    )

                    measurements["Encaps"].append(
                        encaps_us
                    )

                    measurements["Decaps"].append(
                        decaps_us
                    )

    for operation, samples in measurements.items():

        row = {
            "algorithm": algorithm,
            "operation": operation,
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
