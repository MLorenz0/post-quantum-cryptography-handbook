import secrets

import oqs

from cryptography.hazmat.primitives.asymmetric import (
    ec,
    x25519
)

from cryptography.hazmat.primitives import (
    serialization
)


def require_equal(first, second):

    if not secrets.compare_digest(
        first,
        second
    ):

        raise RuntimeError(
            "Shared secret mismatch"
        )


def public_bytes(private_key):

    public_key = private_key.public_key()

    if isinstance(
        private_key,
        x25519.X25519PrivateKey
    ):

        return public_key.public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw
        )

    return public_key.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint
    )


def benchmark_classical(
    benchmark,
    name,
    generate,
    exchange
):

    benchmark.run(
        "key_establishment",
        name,
        "key_generation",
        lambda _: generate()
    )

    benchmark.run(
        "key_establishment",
        name,
        "public_key_export",
        lambda key: public_bytes(key),
        setup=generate,
        output_size=len
    )

    def setup_exchange():

        alice = generate()

        bob = generate()

        return (
            alice,
            bob.public_key(),
            exchange(
                bob,
                alice.public_key()
            )
        )

    benchmark.run(
        "key_establishment",
        name,
        "shared_secret",
        lambda context: exchange(
            context[0],
            context[1]
        ),
        setup=setup_exchange,
        validate=lambda context, result: (
            require_equal(
                result,
                context[2]
            )
        ),
        output_size=len
    )

    def complete_exchange(_):

        alice = generate()

        bob = generate()

        first = exchange(
            alice,
            bob.public_key()
        )

        second = exchange(
            bob,
            alice.public_key()
        )

        return first, second

    benchmark.run(
        "key_establishment",
        name,
        "complete_exchange",
        complete_exchange,
        validate=lambda _, result: (
            require_equal(*result)
        )
    )


def benchmark_mlkem(
    benchmark,
    algorithm
):

    with oqs.KeyEncapsulation(
        algorithm
    ) as recipient:

        with oqs.KeyEncapsulation(
            algorithm
        ) as sender:

            benchmark.run(
                "key_establishment",
                algorithm,
                "key_generation",
                lambda _: recipient.generate_keypair(),
                output_size=len
            )

            public_key = (
                recipient.generate_keypair()
            )

            benchmark.run(
                "key_establishment",
                algorithm,
                "encapsulation",
                lambda _: sender.encap_secret(
                    public_key
                ),
                validate=lambda _, result: (
                    require_equal(
                        recipient.decap_secret(
                            result[0]
                        ),
                        result[1]
                    )
                ),
                output_size=lambda result: (
                    len(result[0])
                )
            )

            benchmark.run(
                "key_establishment",
                algorithm,
                "decapsulation",
                lambda context: (
                    recipient.decap_secret(
                        context[0]
                    )
                ),
                setup=lambda: sender.encap_secret(
                    public_key
                ),
                validate=lambda context, result: (
                    require_equal(
                        context[1],
                        result
                    )
                ),
                output_size=len
            )

            def complete_exchange(_):

                public = (
                    recipient.generate_keypair()
                )

                ciphertext, sender_secret = (
                    sender.encap_secret(public)
                )

                recipient_secret = (
                    recipient.decap_secret(
                        ciphertext
                    )
                )

                return (
                    sender_secret,
                    recipient_secret
                )

            benchmark.run(
                "key_establishment",
                algorithm,
                "complete_exchange",
                complete_exchange,
                validate=lambda _, result: (
                    require_equal(*result)
                )
            )


def run(benchmark):

    benchmark_classical(
        benchmark,
        "X25519",
        x25519.X25519PrivateKey.generate,
        lambda private, public: (
            private.exchange(public)
        )
    )

    for name, curve in [
        ("ECDH-P256", ec.SECP256R1()),
        ("ECDH-P384", ec.SECP384R1())
    ]:

        benchmark_classical(
            benchmark,
            name,
            lambda: ec.generate_private_key(
                curve
            ),
            lambda private, public: (
                private.exchange(
                    ec.ECDH(),
                    public
                )
            )
        )

    available = set(
        oqs.get_enabled_kem_mechanisms()
    )

    for algorithm in [
        "ML-KEM-512",
        "ML-KEM-768",
        "ML-KEM-1024"
    ]:

        if algorithm not in available:

            print("Unavailable:", algorithm)

            continue

        benchmark_mlkem(
            benchmark,
            algorithm
        )
