import csv

from pathlib import Path

import matplotlib.pyplot as plt


RESULTS = Path("results")


# --------------------------------------------------
# Signature operation comparison
# --------------------------------------------------

with (
    RESULTS / "a07_signature_benchmark.csv"
).open(newline="") as file:

    rows = list(csv.DictReader(file))


configurations = [
    "Ed25519",
    "ML-DSA-65",
    "Hybrid"
]

operations = [
    "Key generation",
    "Signing",
    "Verification"
]


lookup = {
    (
        row["configuration"],
        row["operation"]
    ): float(row["mean_ms"])

    for row in rows
}


positions = list(range(len(operations)))

width = 0.25


fig, ax = plt.subplots(
    figsize=(10, 5)
)


for index, configuration in enumerate(configurations):

    offsets = [
        position + (index - 1) * width
        for position in positions
    ]

    values = [
        lookup[(configuration, operation)]
        for operation in operations
    ]

    ax.bar(
        offsets,
        values,
        width=width,
        label=configuration
    )


ax.set_xticks(
    positions,
    operations
)

ax.set_ylabel(
    "Mean execution time (ms)"
)

ax.set_title(
    "Classical, PQC and Hybrid Digital Signatures"
)

ax.legend()

ax.grid(axis="y", alpha=0.25)

fig.tight_layout()


fig.savefig(
    RESULTS / "a07_signature_performance.png",
    dpi=300,
    bbox_inches="tight"
)

fig.savefig(
    RESULTS / "a07_signature_performance.svg",
    bbox_inches="tight"
)

plt.close(fig)


# --------------------------------------------------
# Complete firmware verification performance
# --------------------------------------------------

with (
    RESULTS / "a07_firmware_benchmark.csv"
).open(newline="") as file:

    rows = list(csv.DictReader(file))


rows.sort(
    key=lambda row: int(row["firmware_bytes"])
)


sizes = [
    int(row["firmware_bytes"]) / 1024
    for row in rows
]

times = [
    float(row["mean_ms"])
    for row in rows
]


fig, ax = plt.subplots(
    figsize=(10, 5)
)


ax.plot(
    sizes,
    times,
    marker="o"
)

ax.set_xscale("log")

ax.set_xlabel(
    "Firmware size (KiB, logarithmic scale)"
)

ax.set_ylabel(
    "Mean verification time (ms)"
)

ax.set_title(
    "Hybrid Firmware Verification Performance"
)

ax.grid(alpha=0.25)

fig.tight_layout()


fig.savefig(
    RESULTS / "a07_firmware_performance.png",
    dpi=300,
    bbox_inches="tight"
)

fig.savefig(
    RESULTS / "a07_firmware_performance.svg",
    bbox_inches="tight"
)

plt.close(fig)


print("Benchmark diagrams generated successfully")
