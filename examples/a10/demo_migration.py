import json

from crypto_registry import (
    create_registry
)

from crypto_policy import (
    create_policy,
    PolicyManager,
    PolicyError
)

from secure_application import (
    SecureApplication
)


MESSAGE = (
    b"Industrial controller configuration v1"
)


def show_result(result):

    print(
        json.dumps(
            result,
            indent=4
        )
    )


def main():

    registry = create_registry()

    initial_policy = create_policy(
        "conventional",
        1
    )

    manager = PolicyManager(
        initial_policy,
        registry
    )

    application = SecureApplication(
        registry,
        manager
    )

    print("\nPHASE 1: CONVENTIONAL")

    show_result(
        application.execute(MESSAGE)
    )

    print("\nPHASE 2: HYBRID")

    manager.install(
        create_policy(
            "hybrid",
            2
        )
    )

    show_result(
        application.execute(MESSAGE)
    )

    print("\nPHASE 3: POST-QUANTUM")

    manager.install(
        create_policy(
            "post-quantum",
            3
        )
    )

    show_result(
        application.execute(MESSAGE)
    )

    print("\nTEST: POLICY ROLLBACK")

    try:

        manager.install(
            create_policy(
                "hybrid",
                2
            )
        )

    except PolicyError as error:

        print(
            "Rejected:",
            error
        )

    else:

        raise RuntimeError(
            "Rollback unexpectedly accepted"
        )

    print("\nTEST: ALGORITHM DOWNGRADE")

    try:

        manager.install(
            create_policy(
                "conventional",
                4
            )
        )

    except PolicyError as error:

        print(
            "Rejected:",
            error
        )

    else:

        raise RuntimeError(
            "Downgrade unexpectedly accepted"
        )

    print("\nACTIVE POLICY")

    print(
        manager.current
    )


if __name__ == "__main__":

    main()
