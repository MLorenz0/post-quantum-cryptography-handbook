import csv
import math
import time
import secrets
import statistics

from pathlib import Path

import oqs

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey
)


ITERATIONS = 200

WARMUP = 20

ALGORITHM = "ML-KEM-768"

OUTPUT = Path(
    "results/a06_key_establishment_benchmark.csv"
)

CONFIGURATIONS = [
    ("X25519", True, False),
    ("ML-KEM-768", False, True),
    ("Hybrid", True, True)
]


def elapsed_ms(start):

    return (
        time.perf_counter_ns() - start
    ) / 1_000_000


def run_trial(use_x25519, use_kem):

    sender_secrets = []

    recipient_secrets = []

    kem_recipient = None

    try:

        # ------------------------------------------
        # Recipient key generation
        # ------------------------------------------

        start = time.perf_counter_ns()

        if use_x25519:

            x_recipient = X25519PrivateKey.generate()

            x_recipient_public = (
                x_recipient.public_key()
            )

        if use_kem:

            kem_recipient = oqs.KeyEncapsulation(
                ALGORITHM
            )

            kem_public = (
                kem_recipient.generate_keypair()
            )

        keygen_ms = elapsed_ms(start)

        # ------------------------------------------
        # Sender key establishment
        # ------------------------------------------

        start = time.perf_counter_ns()

        if use_x25519:

            x_sender = X25519PrivateKey.generate()

            x_sender_public = (
                x_sender.public_key()
            )

            sender_secrets.append(
                x_sender.exchange(
                    x_recipient_public
                )
            )

        if use_kem:

            with oqs.KeyEncapsulation(ALGORITHM) as kem:

                ciphertext, shared_secret = (
                    kem.encap_secret(kem_public)
                )

            sender_secrets.append(
                shared_secret
            )

        sender_ms = elapsed_ms(start)

        # ------------------------------------------
        # Recipient shared secret recovery
        # ------------------------------------------

        start = time.perf_counter_ns()

        if use_x25519:

            recipient_secrets.append(
                x_recipient.exchange(
                    x_sender_public
                )
            )

        if use_kem:

            recipient_secrets.append(
                kem_recipient.decap_secret(
                    ciphertext
                )
            )

        recipient_ms = elapsed_ms(start)

        # Verify functional correctness.
        for sender, recipient in zip(
            sender_secrets,
            recipient_secrets
        ):

            if not secrets.compare_digest(
                sender,
                recipient
            ):

                raise RuntimeError(
                    "Shared secret mismatch"
                )

        return (
            keygen_ms,
            sender_ms,
            recipient_ms
        )

    finally:

        if kem_recipient is not None:

            kem_recipient.free()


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


results = []

for name, use_x25519, use_kem in CONFIGURATIONS:

    print("\nBenchmarking:", name)

    measurements = {
        "Recipient key generation": [],
        "Sender key establishment": [],
        "Recipient secret recovery": []
    }

    for iteration in range(
        WARMUP + ITERATIONS
    ):

        keygen, sender, recipient = run_trial(
            use_x25519,
            use_kem
        )

        if iteration >= WARMUP:

            measurements[
                "Recipient key generation"
            ].append(keygen)

            measurements[
                "Sender key establishment"
            ].append(sender)

            measurements[
                "Recipient secret recovery"
            ].append(recipient)

    for operation, samples in measurements.items():

        stats = calculate_statistics(samples)

        row = {
            "configuration": name,
            "operation": operation,
            "iterations": ITERATIONS
        }

        row.update(stats)

        results.append(row)

        print(
            f"  {operation:<28}"
            f"Mean: {stats['mean_ms']:>9.4f} ms"
            f"  P95: {stats['p95_ms']:>9.4f} ms"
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

print("\nResults saved to:", OUTPUT)
