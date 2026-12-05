import os
import secrets

from cryptography.hazmat.primitives.ciphers.aead import (
    AESGCM,
    ChaCha20Poly1305
)


SIZES = [
    64,
    1024,
    16384,
    1048576
]


AAD = b"PQC benchmark v1"


def require_equal(first, second):

    if not secrets.compare_digest(
        first,
        second
    ):

        raise RuntimeError(
            "Decryption mismatch"
        )


def run(benchmark):

    algorithms = [
        (
            "AES-128-GCM",
            lambda: AESGCM(
                AESGCM.generate_key(
                    bit_length=128
                )
            )
        ),
        (
            "AES-256-GCM",
            lambda: AESGCM(
                AESGCM.generate_key(
                    bit_length=256
                )
            )
        ),
        (
            "ChaCha20-Poly1305",
            lambda: ChaCha20Poly1305(
                ChaCha20Poly1305.generate_key()
            )
        )
    ]

    for name, create_cipher in algorithms:

        for size in SIZES:

            cipher = create_cipher()

            plaintext = os.urandom(size)

            counter = 0

            def next_nonce():

                nonlocal counter

                nonce = counter.to_bytes(
                    12,
                    "big"
                )

                counter += 1

                return nonce

            benchmark.run(
                "symmetric",
                name,
                "encrypt",
                lambda nonce: cipher.encrypt(
                    nonce,
                    plaintext,
                    AAD
                ),
                setup=next_nonce,
                validate=lambda nonce, ciphertext: (
                    require_equal(
                        cipher.decrypt(
                            nonce,
                            ciphertext,
                            AAD
                        ),
                        plaintext
                    )
                ),
                message_bytes=size,
                output_size=len,
                throughput=True
            )

            def setup_decryption():

                nonce = next_nonce()

                ciphertext = cipher.encrypt(
                    nonce,
                    plaintext,
                    AAD
                )

                return nonce, ciphertext

            benchmark.run(
                "symmetric",
                name,
                "decrypt",
                lambda context: cipher.decrypt(
                    context[0],
                    context[1],
                    AAD
                ),
                setup=setup_decryption,
                validate=lambda _, result: (
                    require_equal(
                        result,
                        plaintext
                    )
                ),
                message_bytes=size,
                output_size=len,
                throughput=True
            )
