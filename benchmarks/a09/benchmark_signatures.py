import os

import oqs

from cryptography.hazmat.primitives import hashes

from cryptography.hazmat.primitives.asymmetric import (
    ec,
    ed25519,
    padding,
    rsa
)


MESSAGE = os.urandom(1024)


def benchmark_classical(
    benchmark,
    name,
    generate,
    sign,
    verify,
    slow_keygen=False
):

    benchmark.run(
        "signature",
        name,
        "key_generation",
        lambda _: generate(),
        slow=slow_keygen
    )

    private_key = generate()

    public_key = private_key.public_key()

    benchmark.run(
        "signature",
        name,
        "sign",
        lambda _: sign(
            private_key,
            MESSAGE
        ),
        validate=lambda _, signature: (
            verify(
                public_key,
                signature,
                MESSAGE
            )
        ),
        message_bytes=len(MESSAGE),
        output_size=len
    )

    signature = sign(
        private_key,
        MESSAGE
    )

    benchmark.run(
        "signature",
        name,
        "verify",
        lambda _: verify(
            public_key,
            signature,
            MESSAGE
        ),
        message_bytes=len(MESSAGE)
    )


def require_valid(valid):

    if not valid:

        raise RuntimeError(
            "Signature verification failed"
        )


def benchmark_pqc(
    benchmark,
    algorithm,
    slow=False
):

    with oqs.Signature(
        algorithm
    ) as signer:

        with oqs.Signature(
            algorithm
        ) as verifier:

            benchmark.run(
                "signature",
                algorithm,
                "key_generation",
                lambda _: signer.generate_keypair(),
                slow=slow,
                output_size=len
            )

            public_key = (
                signer.generate_keypair()
            )

            benchmark.run(
                "signature",
                algorithm,
                "sign",
                lambda _: signer.sign(
                    MESSAGE
                ),
                validate=lambda _, signature: (
                    require_valid(
                        verifier.verify(
                            MESSAGE,
                            signature,
                            public_key
                        )
                    )
                ),
                slow=slow,
                message_bytes=len(MESSAGE),
                output_size=len
            )

            signature = signer.sign(
                MESSAGE
            )

            benchmark.run(
                "signature",
                algorithm,
                "verify",
                lambda _: verifier.verify(
                    MESSAGE,
                    signature,
                    public_key
                ),
                validate=lambda _, valid: (
                    require_valid(valid)
                ),
                slow=slow,
                message_bytes=len(MESSAGE)
            )


def run(benchmark):

    pss = padding.PSS(
        mgf=padding.MGF1(
            hashes.SHA256()
        ),
        salt_length=32
    )

    benchmark_classical(
        benchmark,
        "RSA-3072-PSS",
        lambda: rsa.generate_private_key(
            public_exponent=65537,
            key_size=3072
        ),
        lambda key, message: key.sign(
            message,
            pss,
            hashes.SHA256()
        ),
        lambda key, signature, message: (
            key.verify(
                signature,
                message,
                pss,
                hashes.SHA256()
            )
        ),
        slow_keygen=True
    )

    for name, curve, digest in [
        (
            "ECDSA-P256",
            ec.SECP256R1(),
            hashes.SHA256()
        ),
        (
            "ECDSA-P384",
            ec.SECP384R1(),
            hashes.SHA384()
        )
    ]:

        benchmark_classical(
            benchmark,
            name,
            lambda: ec.generate_private_key(
                curve
            ),
            lambda key, message: key.sign(
                message,
                ec.ECDSA(digest)
            ),
            lambda key, signature, message: (
                key.verify(
                    signature,
                    message,
                    ec.ECDSA(digest)
                )
            )
        )

    benchmark_classical(
        benchmark,
        "Ed25519",
        ed25519.Ed25519PrivateKey.generate,
        lambda key, message: key.sign(
            message
        ),
        lambda key, signature, message: (
            key.verify(
                signature,
                message
            )
        )
    )

    available = set(
        oqs.get_enabled_sig_mechanisms()
    )

    for algorithm in [
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87"
    ]:

        if algorithm not in available:

            print("Unavailable:", algorithm)

            continue

        benchmark_pqc(
            benchmark,
            algorithm
        )

    slh_algorithms = []

    for algorithm in sorted(available):

        normalised = (
            algorithm.upper()
            .replace("_", "-")
        )

        if (
            normalised.startswith("SLH-DSA")
            and "PURE" in normalised
        ):

            slh_algorithms.append(
                algorithm
            )

    if not slh_algorithms:

        print(
            "No recognised pure SLH-DSA "
            "identifiers found."
        )

        print(
            "Inspect enabled signature algorithms."
        )

    for algorithm in slh_algorithms:

        benchmark_pqc(
            benchmark,
            algorithm,
            slow=True
        )
