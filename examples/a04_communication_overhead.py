import math

ALGORITHMS = {
    "ML-DSA-65": 3309,
    "SLH-DSA-128s": 7856,
    "SLH-DSA-128f": 17088,
    "SLH-DSA-192s": 16224,
    "SLH-DSA-192f": 35664,
    "SLH-DSA-256s": 29792,
    "SLH-DSA-256f": 49856
}

PAYLOADS = {
    "CAN": 8,
    "CAN FD": 64,
    "Generic": 1500
}

print(
    f"{'Algorithm':<20}"
    f"{'Signature':>12}"
    f"{'CAN':>10}"
    f"{'CAN FD':>10}"
    f"{'Generic':>10}"
)

print("-" * 62)

for algorithm, size in ALGORITHMS.items():

    frames = [
        math.ceil(size / payload)
        for payload in PAYLOADS.values()
    ]

    print(
        f"{algorithm:<20}"
        f"{size:>12}"
        f"{frames[0]:>10}"
        f"{frames[1]:>10}"
        f"{frames[2]:>10}"
    )
