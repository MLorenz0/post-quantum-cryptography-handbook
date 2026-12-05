import csv
import math
import time
import statistics

from pathlib import Path

from a08_negotiation_tests import (
    check_port_available,
    start_server,
    stop_server,
    connect_client,
    extract_group
)


ITERATIONS = 100

WARMUP = 10

GROUPS = [
    "X25519",
    "X25519MLKEM768",
    "MLKEM768"
]

OUTPUT = Path("results/a08_tls_benchmark.csv")


def calculate_statistics(samples):

    ordered = sorted(samples)

    p95_index = math.ceil(
        0.95 * len(ordered)
    ) - 1

    return {
        "mean_ms": statistics.mean(samples),
        "median_ms": statistics.median(samples),
        "stdev_ms": statistics.pstdev(samples),
        "p95_ms": ordered[p95_index],
        "min_ms": min(samples),
        "max_ms": max(samples)
    }


results = []


for group in GROUPS:

    print("Benchmarking:", group)

    check_port_available()

    server = start_server(group)

    samples = []

    try:

        for iteration in range(
            WARMUP + ITERATIONS
        ):

            start = time.perf_counter_ns()

            returncode, output = connect_client(
                group
            )

            elapsed_ms = (
                time.perf_counter_ns() - start
            ) / 1_000_000

            negotiated_group = extract_group(
                output
            )

            if (
                returncode != 0
                or "Verification: OK" not in output
                or negotiated_group is None
                or negotiated_group.lower() != group.lower()
            ):

                raise RuntimeError(
                    "TLS connection verification failed:\n"
                    + output
                )

            if iteration >= WARMUP:

                samples.append(elapsed_ms)

    finally:

        stop_server(server)

    stats = calculate_statistics(samples)

    row = {
        "group": group,
        "iterations": ITERATIONS
    }

    row.update(stats)

    results.append(row)

    print(
        f"  Mean: {stats['mean_ms']:.4f} ms"
    )

    print(
        f"  P95:  {stats['p95_ms']:.4f} ms"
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
