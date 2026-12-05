import argparse
import csv
import statistics

from pathlib import Path

import matplotlib.pyplot as plt


parser = argparse.ArgumentParser()

parser.add_argument("algorithm")

parser.add_argument("operation")

parser.add_argument(
    "--message-bytes",
    type=int
)

args = parser.parse_args()


with Path(
    "results/a09/benchmark_samples.csv"
).open(newline="") as file:

    rows = list(
        csv.DictReader(file)
    )


selected = [
    row for row in rows
    if (
        row["algorithm"] == args.algorithm
        and row["operation"] == args.operation
    )
]


if args.message_bytes is not None:

    selected = [
        row for row in selected
        if row["message_bytes"] == str(
            args.message_bytes
        )
    ]


message_sizes = {
    row["message_bytes"]
    for row in selected
}


if len(message_sizes) > 1:

    raise SystemExit(
        "Specify --message-bytes "
        "to avoid mixing message sizes."
    )


samples = [
    int(row["elapsed_ns"]) / 1000
    for row in selected
]


if not samples:

    raise SystemExit(
        "No matching benchmark samples"
    )


fig, ax = plt.subplots(
    figsize=(10, 5)
)


ax.hist(
    samples,
    bins="auto",
    edgecolor="black",
    alpha=0.75
)


ax.axvline(
    statistics.mean(samples),
    linestyle="--",
    label="Mean"
)


ax.axvline(
    statistics.median(samples),
    linestyle=":",
    label="Median"
)


ax.set_xlabel(
    "Execution time (microseconds)"
)

ax.set_ylabel(
    "Number of observations"
)

ax.set_title(
    f"{args.algorithm}: {args.operation}"
)

ax.legend()

fig.tight_layout()


output = Path(
    "results/a09/diagrams"
)

output.mkdir(
    parents=True,
    exist_ok=True
)


name = (
    f"{args.algorithm}_"
    f"{args.operation}_distribution"
)


if args.message_bytes is not None:

    name += f"_{args.message_bytes}"


fig.savefig(
    output / f"{name}.png",
    dpi=300
)

fig.savefig(
    output / f"{name}.svg"
)

plt.close(fig)
