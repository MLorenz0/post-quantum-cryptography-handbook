import os
import csv
import time
import statistics

from pathlib import Path

from a07_hybrid_firmware import (
    generate_keypair,
    sign_firmware,
    verify_firmware,
    Policy
)


PRODUCT_ID = bytes.fromhex(
    "00112233445566778899aabbccddeeff"
)

HARDWARE_REVISION = 1

ITERATIONS = 50

WARMUP = 5


SIZES = [
    4 * 1024,
    32 * 1024,
    128 * 1024,
    1024 * 1024,
    10 * 1024 * 1024
]


OUTPUT = Path(
    "results/a07_firmware_benchmark.csv"
)


public_bundle, private_bundle = generate_keypair()

results = []


for size in SIZES:

    firmware = os.urandom(size)

    package = sign_firmware(
        firmware,
        PRODUCT_ID,
        HARDWARE_REVISION,
        2,
        private_bundle
    )

    samples = []

    for iteration in range(
        WARMUP + ITERATIONS
    ):

        start = time.perf_counter_ns()

        result = verify_firmware(
            package,
            public_bundle,
            PRODUCT_ID,
            HARDWARE_REVISION,
            1,
            Policy.AND
        )

        elapsed = (
            time.perf_counter_ns() - start
        ) / 1_000_000

        if result["firmware"] != firmware:

            raise RuntimeError(
                "Firmware verification mismatch"
            )

        if iteration >= WARMUP:

            samples.append(elapsed)


    mean_ms = statistics.mean(samples)

    row = {
        "firmware_bytes": size,
        "package_bytes": len(package),
        "overhead_bytes": len(package) - size,
        "iterations": ITERATIONS,
        "mean_ms": mean_ms,
        "median_ms": statistics.median(samples),
        "min_ms": min(samples),
        "max_ms": max(samples)
    }

    results.append(row)

    print(
        f"Firmware: {size:>10} bytes"
        f" | Mean verification: {mean_ms:>9.4f} ms"
    )


OUTPUT.parent.mkdir(
    parents=True,
    exist_ok=True
)


with OUTPUT.open("w", newline="") as file:

    writer = csv.DictWriter(
        file,
        fieldnames=list(results[0].keys())
    )

    writer.writeheader()

    writer.writerows(results)


print("Results saved to:", OUTPUT)
