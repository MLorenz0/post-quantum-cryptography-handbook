import csv
import math
import os
import sys
import time
import statistics

from pathlib import Path


# Import the reusable laboratory module.
EXAMPLES = (
    Path(__file__).resolve().parents[1]
    / "examples"
)

sys.path.insert(0, str(EXAMPLES))

from a05_pqc_crypto import (
    generate_keypair,
    encrypt,
    decrypt
)


SIZES = [
    16,
    256,
    1024,
    32 * 1024,
    128 * 1024,
    1024 * 1024,
    10 * 1024 * 1024
]

ITERATIONS = 50
WARMUP = 5

OUTPUT_FILE = Path(
    "results/pqc_encryption_benchmark.csv"
)

results = []

public_key, private_key = generate_keypair()


def calculate_statistics(samples):

    ordered = sorted(samples)

    p95_index = (
        math.ceil(0.95 * len(ordered)) - 1
    )

    return {
        "mean_ms": statistics.mean(samples),
        "median_ms": statistics.median(samples),
        "stdev_ms": statistics.pstdev(samples),
        "p95_ms": ordered[p95_index],
        "min_ms": min(samples),
        "max_ms": max(samples)
    }


for size in SIZES:

    plaintext = os.urandom(size)

    encryption_times = []
    decryption_times = []

    print(
        f"\nBenchmarking {size} bytes",
        flush=True
    )

    for iteration in range(
        WARMUP + ITERATIONS
    ):

        # Measure complete encryption.
        start = time.perf_counter_ns()

        package = encrypt(
            plaintext,
            public_key
        )

        end = time.perf_counter_ns()

        encryption_ms = (
            end - start
        ) / 1_000_000

        # Measure complete decryption.
        start = time.perf_counter_ns()

        recovered = decrypt(
            package,
            private_key
        )

        end = time.perf_counter_ns()

        decryption_ms = (
            end - start
        ) / 1_000_000

        # Verify the recovered data outside
        # the measured operations.
        if recovered != plaintext:
            raise RuntimeError(
                "Functional verification failed"
            )

        if iteration >= WARMUP:

            encryption_times.append(
                encryption_ms
            )

            decryption_times.append(
                decryption_ms
            )

    for operation, samples in [
        ("Encrypt", encryption_times),
        ("Decrypt", decryption_times)
    ]:

        stats = calculate_statistics(samples)

        throughput = (
            size / (1024 * 1024)
        ) / (
            stats["mean_ms"] / 1000
        )

        row = {
            "plaintext_bytes": size,
            "package_bytes": len(package),
            "overhead_bytes": len(package) - size,
            "operation": operation,
            "iterations": ITERATIONS,
            "throughput_mib_s": throughput
        }

        row.update(stats)

        results.append(row)

        print(
            f"  {operation:<8}"
            f"Mean: {stats['mean_ms']:>10.3f} ms"
            f"  P95: {stats['p95_ms']:>10.3f} ms"
            f"  Throughput: {throughput:>10.2f} MiB/s"
        )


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
