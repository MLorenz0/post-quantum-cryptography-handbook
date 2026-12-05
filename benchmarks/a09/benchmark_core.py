import csv
import math
import statistics
import time

from pathlib import Path


RESULTS = Path("results/a09")

PROFILES = {
    "quick": {
        "warmup": 5,
        "iterations": 100,
        "slow_iterations": 5
    },
    "standard": {
        "warmup": 20,
        "iterations": 1000,
        "slow_iterations": 30
    },
    "extended": {
        "warmup": 100,
        "iterations": 10000,
        "slow_iterations": 100
    }
}


SUMMARY_FIELDS = [
    "category",
    "algorithm",
    "operation",
    "iterations",
    "message_bytes",
    "output_bytes",
    "mean_us",
    "median_us",
    "stdev_us",
    "p95_us",
    "p99_us",
    "min_us",
    "max_us",
    "cv_percent",
    "throughput_mib_s"
]


SAMPLE_FIELDS = [
    "category",
    "algorithm",
    "operation",
    "message_bytes",
    "iteration",
    "elapsed_ns"
]


def percentile(samples, fraction):

    ordered = sorted(samples)

    index = math.ceil(
        fraction * len(ordered)
    ) - 1

    return ordered[max(0, index)]


def calculate_statistics(samples_ns):

    if not samples_ns:

        raise ValueError(
            "No benchmark samples available"
        )

    samples_us = [
        sample / 1000
        for sample in samples_ns
    ]

    mean = statistics.mean(samples_us)

    stdev = statistics.pstdev(samples_us)

    return {
        "mean_us": mean,
        "median_us": statistics.median(samples_us),
        "stdev_us": stdev,
        "p95_us": percentile(samples_us, 0.95),
        "p99_us": percentile(samples_us, 0.99),
        "min_us": min(samples_us),
        "max_us": max(samples_us),
        "cv_percent": (
            stdev / mean * 100
            if mean > 0 else 0
        )
    }


class Benchmark:

    def __init__(self, profile="standard"):

        if profile not in PROFILES:

            raise ValueError(
                "Unknown benchmark profile"
            )

        self.profile = PROFILES[profile]

        self.summary = []

        self.samples = []


    def run(
        self,
        category,
        algorithm,
        operation,
        function,
        setup=None,
        validate=None,
        slow=False,
        message_bytes=None,
        output_size=None,
        throughput=False
    ):

        warmup = self.profile["warmup"]

        iterations = (
            self.profile["slow_iterations"]
            if slow
            else self.profile["iterations"]
        )

        durations = []

        observed_sizes = []

        print(
            f"{algorithm:30} "
            f"{operation:20} "
            f"({iterations} iterations)"
        )

        for iteration in range(
            warmup + iterations
        ):

            context = (
                setup()
                if setup is not None
                else None
            )

            start = time.perf_counter_ns()

            result = function(context)

            elapsed = (
                time.perf_counter_ns() - start
            )

            if validate is not None:

                validate(context, result)

            if iteration >= warmup:

                durations.append(elapsed)

                if output_size is not None:

                    observed_sizes.append(
                        output_size(result)
                    )

                self.samples.append({
                    "category": category,
                    "algorithm": algorithm,
                    "operation": operation,
                    "message_bytes": message_bytes,
                    "iteration": iteration - warmup + 1,
                    "elapsed_ns": elapsed
                })

        stats = calculate_statistics(durations)

        row = {
            "category": category,
            "algorithm": algorithm,
            "operation": operation,
            "iterations": iterations,
            "message_bytes": message_bytes,
            "output_bytes": (
                statistics.mean(observed_sizes)
                if observed_sizes else None
            ),
            "throughput_mib_s": None
        }

        row.update(stats)

        if throughput and message_bytes:

            total_bytes = (
                message_bytes * iterations
            )

            total_seconds = (
                sum(durations) / 1_000_000_000
            )

            row["throughput_mib_s"] = (
                total_bytes
                / total_seconds
                / 1_048_576
            )

        self.summary.append(row)

        print(
            f"  Median: {stats['median_us']:.3f} us"
        )

        print(
            f"  P95:    {stats['p95_us']:.3f} us"
        )

        return row


    def save(self):

        RESULTS.mkdir(
            parents=True,
            exist_ok=True
        )

        summary_file = (
            RESULTS / "benchmark_results.csv"
        )

        samples_file = (
            RESULTS / "benchmark_samples.csv"
        )

        with summary_file.open(
            "w",
            newline=""
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=SUMMARY_FIELDS
            )

            writer.writeheader()

            writer.writerows(self.summary)

        with samples_file.open(
            "w",
            newline=""
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=SAMPLE_FIELDS
            )

            writer.writeheader()

            writer.writerows(self.samples)

        print("Results saved:", summary_file)

        print("Samples saved:", samples_file)
