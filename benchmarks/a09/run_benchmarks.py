import argparse

from benchmark_core import Benchmark, PROFILES

from benchmark_environment import save_environment

import benchmark_kem
import benchmark_signatures
import benchmark_symmetric
import benchmark_hashes
import benchmark_hybrid


MODULES = {
    "kem": benchmark_kem,
    "signatures": benchmark_signatures,
    "symmetric": benchmark_symmetric,
    "hashes": benchmark_hashes,
    "hybrid": benchmark_hybrid
}


def main():

    parser = argparse.ArgumentParser(
        description=(
            "Conventional and post-quantum "
            "cryptography benchmark"
        )
    )

    parser.add_argument(
        "--profile",
        choices=list(PROFILES),
        default="standard"
    )

    parser.add_argument(
        "--category",
        choices=[
            "all",
            *MODULES.keys()
        ],
        default="all"
    )

    args = parser.parse_args()

    categories = (
        list(MODULES)
        if args.category == "all"
        else [args.category]
    )

    save_environment(
        args.profile,
        categories
    )

    benchmark = Benchmark(
        args.profile
    )

    for category in categories:

        print()

        print("=" * 60)

        print(
            "Benchmark category:",
            category
        )

        print("=" * 60)

        MODULES[category].run(
            benchmark
        )

    benchmark.save()


if __name__ == "__main__":

    main()
