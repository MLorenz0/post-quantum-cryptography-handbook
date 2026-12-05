import csv
import math
import time
import statistics

from pathlib import Path
from contextlib import ExitStack

import oqs

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey
)

from a07_hybrid_firmware import (
    DOMAIN,
    MANIFEST_SIZE
)


ITERATIONS = 200

WARMUP = 20

ALGORITHM = "ML-DSA-65"

MESSAGE = DOMAIN + bytes(MANIFEST_SIZE)

OUTPUT = Path(
    "results/a07_signature_benchmark.csv"
)


CONFIGURATIONS = [
    ("Ed25519", True, False),
    ("ML-DSA-65", False, True),
    ("Hybrid", True, True)
]


def elapsed_ms(start):

    return (
        time.perf_counter_ns() - start
    ) / 1_000_000


def run_trial(use_classical, use_pqc):

    with ExitStack() as stack:

        # Prepare library objects outside the
        # measured cryptographic operations.

        if use_pqc:

            pqc_signer = stack.enter_context(
                oqs.Signature(ALGORITHM)
            )

            pqc_verifier = stack.enter_context(
                oqs.Signature(ALGORITHM)
            )


        # ------------------------------------------
        # Key generation
        # ------------------------------------------

        start = time.perf_counter_ns()

        if use_classical:

            classical_private = (
                Ed25519PrivateKey.generate()
            )

            classical_public = (
                classical_private.public_key()
            )

        if use_pqc:

            pqc_public = (
                pqc_signer.generate_keypair()
            )

        keygen_ms = elapsed_ms(start)


        # ------------------------------------------
        # Signature generation
        # ------------------------------------------

        start = time.perf_counter_ns()

        if use_classical:

            classical_signature = (
                classical_private.sign(MESSAGE)
            )

        if use_pqc:

            pqc_signature = pqc_signer.sign(
                MESSAGE
            )

        sign_ms = elapsed_ms(start)


        # ------------------------------------------
        # Signature verification
        # ------------------------------------------

        start = time.perf_counter_ns()

        if use_classical:

            classical_public.verify(
                classical_signature,
                MESSAGE
            )

        if use_pqc:

            pqc_valid = pqc_verifier.verify(
                MESSAGE,
                pqc_signature,
                pqc_public
            )

            if not pqc_valid:

                raise RuntimeError(
                    "ML-DSA verification failed"
                )

        verify_ms = elapsed_ms(start)


        return (
            keygen_ms,
            sign_ms,
            verify_ms
        )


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


for name, use_classical, use_pqc in CONFIGURATIONS:

    print("\nBenchmarking:", name)

    measurements = {
        "Key generation": [],
        "Signing": [],
        "Verification": []
    }

    for iteration in range(
        WARMUP + ITERATIONS
    ):

        keygen, sign, verify = run_trial(
            use_classical,
            use_pqc
        )

        if iteration >= WARMUP:

            measurements[
                "Key generation"
            ].append(keygen)

            measurements[
                "Signing"
            ].append(sign)

            measurements[
                "Verification"
            ].append(verify)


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
            f"  {operation:<20}"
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
