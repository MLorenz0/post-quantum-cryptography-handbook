import csv

from pathlib import Path

import matplotlib.pyplot as plt


INPUT = Path(
    "results/a06_key_establishment_benchmark.csv"
)

OUTPUT = Path(
    "results/a06_key_establishment_comparison.png"
)

with INPUT.open("r", newline="") as file:

    rows = list(
        csv.DictReader(file)
    )

configurations = [
    "X25519",
    "ML-KEM-768",
    "Hybrid"
]

operations = [
    "Recipient key generation",
    "Sender key establishment",
    "Recipient secret recovery"
]

lookup = {
    (
        row["configuration"],
        row["operation"]
    ): float(row["mean_ms"])

    for row in rows
}

positions = list(
    range(len(operations))
)

width = 0.25

fig, ax = plt.subplots(
    figsize=(10, 5)
)

for index, configuration in enumerate(configurations):

    values = [
        lookup[(configuration, operation)]
        for operation in operations
    ]

    offsets = [
        position + (index - 1) * width
        for position in positions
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
    "Classical, Post-Quantum and Hybrid Key Establishment"
)

ax.legend()

ax.grid(
    axis="y",
    alpha=0.25
)

fig.tight_layout()

fig.savefig(
    OUTPUT,
    dpi=300,
    bbox_inches="tight"
)

fig.savefig(
    OUTPUT.with_suffix(".svg"),
    bbox_inches="tight"
)

print("Diagrams saved to:")
print(OUTPUT)
print(OUTPUT.with_suffix(".svg"))

plt.show()
