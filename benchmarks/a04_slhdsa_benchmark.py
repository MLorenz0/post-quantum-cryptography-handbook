import argparse
import csv
import math
import statistics
import time
from pathlib import Path

import oqs

parser = argparse.ArgumentParser()

parser.add_argument(
    "--iterations",
    type=int,
    default=20
)

parser.add_argument(
    "--warmup",
    type=int,
    default=2
)

args = parser.parse_args()

if args.iterations < 1 or args.warmup < 0:
    parser.error("Invalid iteration count")

ITERATIONS = args.iterations
WARMUP = args.warmup

MESSAGE = b"A" * 1024

OUTPUT_FILE = Path(
    "results/slhdsa_benchmark.csv"
)

ALGORITHMS = [
    f"SLH_DSA_PURE_{family}_{parameter}"
    for family in ["SHA2", "SHAKE"]
    for parameter in [
        "128S", "128F",
        "192S", "192F",
        "256S", "256F"
    ]
]

enabled = set(
    oqs.get_enabled_sig_mechanisms()
)

results = []


def calculate_statistics(samples):

    ordered = sorted(samples)

    p95_index = (
        math.ceil(0.95 * len(ordered)) - 1
    )

    return {
        "mean_us": statistics.mean(samples),
        "median_us": statistics.median(samples),
        "stdev_us": statistics.pstdev(samples),
        "p95_us": ordered[p95_index],
        "min_us": min(samples),
        "max_us": max(samples)
    }


def measure(function, *arguments):

    start = time.perf_counter_ns()

    result = function(*arguments)

    end = time.perf_counter_ns()

    duration_us = (end - start) / 1000

    return result, duration_us


for algorithm in ALGORITHMS:

    if algorithm not in enabled:
        print("Skipping:", algorithm)
        continue

    print("\nBenchmarking:", algorithm, flush=True)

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

                public_key, keygen_us = measure(
                    signer.generate_keypair
                )

                signature, sign_us = measure(
                    signer.sign,
                    MESSAGE
                )

                valid, verify_us = measure(
                    verifier.verify,
                    MESSAGE,
                    signature,
                    public_key
                )

                if not valid:
                    raise RuntimeError(
                        f"Verification failed: {algorithm}"
                    )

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

                print(
                    f"\r  Progress: "
                    f"{iteration + 1}/"
                    f"{WARMUP + ITERATIONS}",
                    end="",
                    flush=True
                )

    print()

    for operation, samples in measurements.items():

        row = {
            "algorithm": algorithm,
            "operation": operation,
            "message_bytes": len(MESSAGE),
            "signature_bytes": len(signature),
            "iterations": ITERATIONS
        }

        row.update(
            calculate_statistics(samples)
        )

        results.append(row)

        print(
            f"  {operation:<8}"
            f"Mean: {row['mean_us']:>12.2f} us"
            f"  P95: {row['p95_us']:>12.2f} us"
        )


if not results:
    raise RuntimeError(
        "No SLH-DSA benchmark results available"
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
