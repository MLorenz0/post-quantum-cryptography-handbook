import csv
import subprocess

from pathlib import Path


CAPTURES = {
    "Classical": Path("captures/tls_classical.pcap"),
    "Hybrid": Path("captures/tls_hybrid.pcap")
}

OUTPUT = Path("results/a08_handshake_sizes.csv")


def extract_handshake_sizes(capture):

    command = [
        "tshark",
        "-r", str(capture),
        "-d", "tcp.port==4433,tls",
        "-Y",
        "tls.handshake.type == 1 || "
        "tls.handshake.type == 2",
        "-T", "fields",
        "-E", "separator=,",
        "-E", "occurrence=f",
        "-e", "tls.handshake.type",
        "-e", "tls.handshake.length"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True,
        timeout=30
    )

    messages = {}

    for line in result.stdout.splitlines():

        fields = line.strip().split(",")

        if len(fields) != 2:
            continue

        message_type, length = fields

        if message_type in ("1", "2") and length:

            if message_type in messages:
                raise RuntimeError(
                    "Multiple handshake messages detected"
                )

            messages[message_type] = int(length) + 4

    if set(messages) != {"1", "2"}:

        raise RuntimeError(
            "Expected one ClientHello and one ServerHello"
        )

    return messages["1"], messages["2"]


rows = []

for configuration, capture in CAPTURES.items():

    client_size, server_size = extract_handshake_sizes(
        capture
    )

    row = {
        "configuration": configuration,
        "client_hello_bytes": client_size,
        "server_hello_bytes": server_size,
        "combined_hello_bytes": client_size + server_size
    }

    rows.append(row)

    print(configuration)

    print("  ClientHello:", client_size, "bytes")

    print("  ServerHello:", server_size, "bytes")

    print("  Combined:", client_size + server_size, "bytes")


OUTPUT.parent.mkdir(
    parents=True,
    exist_ok=True
)

with OUTPUT.open("w", newline="") as file:

    writer = csv.DictWriter(
        file,
        fieldnames=list(rows[0].keys())
    )

    writer.writeheader()

    writer.writerows(rows)


difference = (
    rows[1]["combined_hello_bytes"]
    - rows[0]["combined_hello_bytes"]
)

print("\nAdditional hybrid Hello data:", difference, "bytes")

print("Results saved to:", OUTPUT)
