import argparse
import csv
import json
import os
import resource
import subprocess
import sys

from pathlib import Path

import oqs
import psutil

from cryptography.hazmat.primitives import hashes

from cryptography.hazmat.primitives.asymmetric import (
    ec,
    x25519
)


OUTPUT = Path(
    "results/a09/memory_results.csv"
)


def worker(algorithm):

    process = psutil.Process(
        os.getpid()
    )

    message = b"Memory benchmark" * 64

    rss_before = (
        process.memory_info().rss
    )

    peak_before = resource.getrusage(
        resource.RUSAGE_SELF
    ).ru_maxrss

    if algorithm == "baseline":

        pass

    elif algorithm == "X25519":

        alice = (
            x25519.X25519PrivateKey.generate()
        )

        bob = (
            x25519.X25519PrivateKey.generate()
        )

        first = alice.exchange(
            bob.public_key()
        )

        second = bob.exchange(
            alice.public_key()
        )

        if first != second:

            raise RuntimeError(
                "Shared secret mismatch"
            )

    elif algorithm == "ECDSA-P256":

        key = ec.generate_private_key(
            ec.SECP256R1()
        )

        signature = key.sign(
            message,
            ec.ECDSA(
                hashes.SHA256()
            )
        )

        key.public_key().verify(
            signature,
            message,
            ec.ECDSA(
                hashes.SHA256()
            )
        )

    elif algorithm in (
        oqs.get_enabled_kem_mechanisms()
    ):

        with oqs.KeyEncapsulation(
            algorithm
        ) as recipient:

            with oqs.KeyEncapsulation(
                algorithm
            ) as sender:

                public_key = (
                    recipient.generate_keypair()
                )

                ciphertext, first = (
                    sender.encap_secret(
                        public_key
                    )
                )

                second = recipient.decap_secret(
                    ciphertext
                )

                if first != second:

                    raise RuntimeError(
                        "Shared secret mismatch"
                    )

    elif algorithm in (
        oqs.get_enabled_sig_mechanisms()
    ):

        with oqs.Signature(
            algorithm
        ) as signer:

            with oqs.Signature(
                algorithm
            ) as verifier:

                public_key = (
                    signer.generate_keypair()
                )

                signature = signer.sign(
                    message
                )

                if not verifier.verify(
                    message,
                    signature,
                    public_key
                ):

                    raise RuntimeError(
                        "Signature verification failed"
                    )

    else:

        raise ValueError(
            "Unsupported algorithm"
        )

    rss_after = (
        process.memory_info().rss
    )

    peak_after = resource.getrusage(
        resource.RUSAGE_SELF
    ).ru_maxrss

    # Linux reports ru_maxrss in KiB.

    return {
        "algorithm": algorithm,
        "rss_before_bytes": rss_before,
        "rss_after_bytes": rss_after,
        "peak_before_kib": peak_before,
        "peak_after_kib": peak_after,
        "peak_increase_kib": (
            peak_after - peak_before
        )
    }


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--worker"
    )

    parser.add_argument(
        "--repeats",
        type=int,
        default=5
    )

    args = parser.parse_args()

    if args.worker:

        print(
            json.dumps(
                worker(args.worker)
            )
        )

        return

    if args.repeats < 1:

        parser.error(
            "Repeats must be positive"
        )

    algorithms = [
        "baseline",
        "X25519",
        "ECDSA-P256"
    ]

    algorithms.extend(
        algorithm
        for algorithm in [
            "ML-KEM-512",
            "ML-KEM-768",
            "ML-KEM-1024"
        ]
        if algorithm in (
            oqs.get_enabled_kem_mechanisms()
        )
    )

    algorithms.extend(
        algorithm
        for algorithm in [
            "ML-DSA-44",
            "ML-DSA-65",
            "ML-DSA-87"
        ]
        if algorithm in (
            oqs.get_enabled_sig_mechanisms()
        )
    )

    algorithms.extend(
        algorithm
        for algorithm in (
            oqs.get_enabled_sig_mechanisms()
        )
        if (
            algorithm.upper()
            .replace("_", "-")
            .startswith("SLH-DSA")
            and "PURE" in algorithm.upper()
        )
    )

    rows = []

    for algorithm in algorithms:

        for repetition in range(
            args.repeats
        ):

            result = subprocess.run(
                [
                    sys.executable,
                    __file__,
                    "--worker",
                    algorithm
                ],
                capture_output=True,
                text=True,
                check=True,
                timeout=300
            )

            row = json.loads(
                result.stdout
            )

            row["repetition"] = (
                repetition + 1
            )

            rows.append(row)

            print(
                algorithm,
                "peak RSS:",
                row["peak_after_kib"],
                "KiB"
            )

    OUTPUT.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with OUTPUT.open(
        "w",
        newline=""
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=list(
                rows[0].keys()
            )
        )

        writer.writeheader()

        writer.writerows(rows)

    print("Results saved:", OUTPUT)


if __name__ == "__main__":

    main()
