from a07_hybrid_firmware import (
    Policy,
    evaluate_policy
)


scenarios = [
    (True, True),
    (True, False),
    (False, True),
    (False, False)
]


print(
    f"{'Classical':<12}"
    f"{'PQC':<12}"
    f"{'Classical only':<18}"
    f"{'PQC only':<12}"
    f"{'AND':<10}"
    f"{'OR':<10}"
)


for classical_valid, pqc_valid in scenarios:

    decisions = []

    for policy in (
        Policy.CLASSICAL_ONLY,
        Policy.PQC_ONLY,
        Policy.AND,
        Policy.OR
    ):

        accepted = evaluate_policy(
            classical_valid,
            pqc_valid,
            policy
        )

        decisions.append(
            "ACCEPT" if accepted else "REJECT"
        )

    print(
        f"{str(classical_valid):<12}"
        f"{str(pqc_valid):<12}"
        f"{decisions[0]:<18}"
        f"{decisions[1]:<12}"
        f"{decisions[2]:<10}"
        f"{decisions[3]:<10}"
    )
