import csv

from pathlib import Path

import matplotlib.pyplot as plt


RESULTS = Path("results")

INPUT = RESULTS / "a08_tls_benchmark.csv"


with INPUT.open(newline="") as file:

    rows = list(csv.DictReader(file))


groups = [
    row["group"]
    for row in rows
]

means = [
    float(row["mean_ms"])
    for row in rows
]

medians = [
    float(row["median_ms"])
    for row in rows
]

p95 = [
    float(row["p95_ms"])
    for row in rows
]


positions = list(range(len(groups)))

width = 0.25


fig, ax = plt.subplots(
    figsize=(10, 5)
)


ax.bar(
    [x - width for x in positions],
    means,
    width,
    label="Mean"
)

ax.bar(
    positions,
    medians,
    width,
    label="Median"
)

ax.bar(
    [x + width for x in positions],
    p95,
    width,
    label="P95"
)


ax.set_xticks(
    positions,
    groups
)

ax.set_ylabel(
    "Connection establishment latency (ms)"
)

ax.set_title(
    "TLS 1.3 Key Establishment Performance"
)

ax.legend()

ax.grid(axis="y", alpha=0.25)

fig.tight_layout()


fig.savefig(
    RESULTS / "a08_tls_performance.png",
    dpi=300,
    bbox_inches="tight"
)

fig.savefig(
    RESULTS / "a08_tls_performance.svg",
    bbox_inches="tight"
)

plt.close(fig)


print("Benchmark diagrams generated")
