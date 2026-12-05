import hashlib
import os
import secrets


ALGORITHMS = [
    "sha256",
    "sha384",
    "sha512",
    "sha3_256",
    "sha3_384",
    "sha3_512"
]


SIZES = [
    64,
    1024,
    16384,
    1048576
]


def require_equal(first, second):

    if not secrets.compare_digest(
        first,
        second
    ):

        raise RuntimeError(
            "Hash verification failed"
        )


def run(benchmark):

    for algorithm in ALGORITHMS:

        for size in SIZES:

            message = os.urandom(size)

            expected = hashlib.new(
                algorithm,
                message
            ).digest()

            benchmark.run(
                "hash",
                algorithm,
                "digest",
                lambda _: hashlib.new(
                    algorithm,
                    message
                ).digest(),
                validate=lambda _, result: (
                    require_equal(
                        result,
                        expected
                    )
                ),
                message_bytes=size,
                output_size=len,
                throughput=True
            )
