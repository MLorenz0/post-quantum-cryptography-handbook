from enum import IntEnum


class MigrationState(IntEnum):

    CLASSICAL = 1

    HYBRID_AND = 2

    PQC_ONLY = 3


ALLOWED_TRANSITIONS = {
    MigrationState.CLASSICAL: {
        MigrationState.HYBRID_AND
    },
    MigrationState.HYBRID_AND: {
        MigrationState.PQC_ONLY
    },
    MigrationState.PQC_ONLY: set()
}


def transition(
    current_state,
    requested_state,
    authorised,
    prerequisites_satisfied
):

    if not authorised:

        raise ValueError(
            "Unauthorised policy transition"
        )

    if not prerequisites_satisfied:

        raise ValueError(
            "Migration prerequisites not satisfied"
        )

    if requested_state not in ALLOWED_TRANSITIONS[
        current_state
    ]:

        raise ValueError(
            "Prohibited policy transition"
        )

    return requested_state


state = MigrationState.CLASSICAL

print("Initial state:", state.name)


tests = [
    (
        MigrationState.HYBRID_AND,
        False,
        True,
        False
    ),
    (
        MigrationState.HYBRID_AND,
        True,
        False,
        False
    ),
    (
        MigrationState.HYBRID_AND,
        True,
        True,
        True
    ),
    (
        MigrationState.CLASSICAL,
        True,
        True,
        False
    ),
    (
        MigrationState.PQC_ONLY,
        True,
        True,
        True
    ),
    (
        MigrationState.HYBRID_AND,
        True,
        True,
        False
    )
]


for requested, authorised, ready, expected in tests:

    previous_state = state

    try:

        state = transition(
            state,
            requested,
            authorised,
            ready
        )

        accepted = True

    except ValueError:

        accepted = False

    print(
        f"{previous_state.name}"
        f" -> {requested.name}"
        f" | {'ACCEPTED' if accepted else 'REJECTED'}"
    )

    if accepted != expected:

        raise RuntimeError(
            "Unexpected policy transition result"
        )


print("Final state:", state.name)
