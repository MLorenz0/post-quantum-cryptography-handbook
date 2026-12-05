import csv

from pathlib import Path

import matplotlib.pyplot as plt


RESULTS = Path("results/a09")

OUTPUT = RESULTS / "diagrams"

OUTPUT.mkdir(
    parents=True,
    exist_ok=True
)


with (
    RESULTS / "benchmark_results.csv"
).open(newline="") as file:

    rows = list(
        csv.DictReader(file)
    )


def save(fig, name):

    fig.tight_layout()

    fig.savefig(
        OUTPUT / f"{name}.png",
        dpi=300,
        bbox_inches="tight"
    )

    fig.savefig(
        OUTPUT / f"{name}.svg",
        bbox_inches="tight"
    )

    plt.close(fig)


def latency_chart(
    category,
    operation,
    name,
    title
):

    selected = [
        row for row in rows
        if (
            row["category"] == category
            and row["operation"] == operation
        )
    ]

    if not selected:

        return

    selected.sort(
        key=lambda row: float(
            row["median_us"]
        )
    )

    labels = [
        row["algorithm"]
        for row in selected
    ]

    median = [
        float(row["median_us"])
        for row in selected
    ]

    p95 = [
        float(row["p95_us"])
        for row in selected
    ]

    positions = list(
        range(len(labels))
    )

    fig, ax = plt.subplots(
        figsize=(
            11,
            max(4, len(labels) * 0.5)
        )
    )

    ax.barh(
        [x - 0.18 for x in positions],
        median,
        height=0.35,
        label="Median"
    )

    ax.barh(
        [x + 0.18 for x in positions],
        p95,
        height=0.35,
        label="P95"
    )

    ax.set_yticks(
        positions,
        labels
    )

    ax.set_xscale("log")

    ax.set_xlabel(
        "Execution time (microseconds)"
    )

    ax.set_title(title)

    ax.legend()

    ax.grid(
        axis="x",
        alpha=0.25
    )

    save(fig, name)


def throughput_chart(
    category,
    operation,
    name,
    title
):

    selected = [
        row for row in rows
        if (
            row["category"] == category
            and row["operation"] == operation
            and row["throughput_mib_s"]
        )
    ]

    if not selected:

        return

    algorithms = sorted({
        row["algorithm"]
        for row in selected
    })

    fig, ax = plt.subplots(
        figsize=(10, 5)
    )

    for algorithm in algorithms:

        subset = sorted(
            [
                row for row in selected
                if row["algorithm"] == algorithm
            ],
            key=lambda row: int(
                row["message_bytes"]
            )
        )

        ax.plot(
            [
                int(row["message_bytes"])
                for row in subset
            ],
            [
                float(
                    row["throughput_mib_s"]
                )
                for row in subset
            ],
            marker="o",
            label=algorithm
        )

    ax.set_xscale("log")

    ax.set_xlabel(
        "Message size (bytes)"
    )

    ax.set_ylabel(
        "Throughput (MiB/s)"
    )

    ax.set_title(title)

    ax.legend()

    ax.grid(alpha=0.25)

    save(fig, name)


latency_chart(
    "key_establishment",
    "key_generation",
    "key_generation",
    "Key Generation Performance"
)

latency_chart(
    "key_establishment",
    "complete_exchange",
    "key_establishment",
    "Complete Key Establishment Performance"
)

latency_chart(
    "key_establishment",
    "encapsulation",
    "mlkem_encapsulation",
    "ML-KEM Encapsulation Performance"
)

latency_chart(
    "key_establishment",
    "decapsulation",
    "mlkem_decapsulation",
    "ML-KEM Decapsulation Performance"
)

latency_chart(
    "signature",
    "key_generation",
    "signature_key_generation",
    "Signature Key Generation Performance"
)

latency_chart(
    "signature",
    "sign",
    "signature_generation",
    "Digital Signature Generation Performance"
)

latency_chart(
    "signature",
    "verify",
    "signature_verification",
    "Digital Signature Verification Performance"
)

throughput_chart(
    "symmetric",
    "encrypt",
    "symmetric_encryption",
    "Symmetric Encryption Throughput"
)

throughput_chart(
    "symmetric",
    "decrypt",
    "symmetric_decryption",
    "Symmetric Decryption Throughput"
)

throughput_chart(
    "hash",
    "digest",
    "hash_throughput",
    "Hash Function Throughput"
)

print("Diagrams saved:", OUTPUT)
