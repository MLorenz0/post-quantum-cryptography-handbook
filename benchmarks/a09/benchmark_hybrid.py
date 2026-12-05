import os
import secrets

import oqs

from cryptography.exceptions import InvalidSignature

from cryptography.hazmat.primitives import hashes

from cryptography.hazmat.primitives.asymmetric import (
    ec,
    x25519
)

from cryptography.hazmat.primitives.kdf.hkdf import (
    HKDF
)


MESSAGE = os.urandom(1024)

SALT = os.urandom(48)

INFO = b"PQC benchmark hybrid KEX v1"


def derive_key(classical_secret, pqc_secret):

    return HKDF(
        algorithm=hashes.SHA384(),
        length=32,
        salt=SALT,
        info=INFO
    ).derive(
        classical_secret + pqc_secret
    )


def require_equal(first, second):

    if not secrets.compare_digest(
        first,
        second
    ):

        raise RuntimeError(
            "Hybrid shared secret mismatch"
        )


def require_valid(valid):

    if not valid:

        raise RuntimeError(
            "Hybrid signature verification failed"
        )


def benchmark_hybrid_kem(benchmark):

    if "ML-KEM-768" not in (
        oqs.get_enabled_kem_mechanisms()
    ):

        print("ML-KEM-768 unavailable")

        return

    with oqs.KeyEncapsulation(
        "ML-KEM-768"
    ) as recipient:

        with oqs.KeyEncapsulation(
            "ML-KEM-768"
        ) as sender:

            def exchange(_):

                alice = (
                    x25519.X25519PrivateKey.generate()
                )

                bob = (
                    x25519.X25519PrivateKey.generate()
                )

                public_key = (
                    recipient.generate_keypair()
                )

                ciphertext, pqc_bob = (
                    sender.encap_secret(
                        public_key
                    )
                )

                pqc_alice = (
                    recipient.decap_secret(
                        ciphertext
                    )
                )

                classical_alice = alice.exchange(
                    bob.public_key()
                )

                classical_bob = bob.exchange(
                    alice.public_key()
                )

                alice_key = derive_key(
                    classical_alice,
                    pqc_alice
                )

                bob_key = derive_key(
                    classical_bob,
                    pqc_bob
                )

                return alice_key, bob_key

            benchmark.run(
                "hybrid",
                "X25519+ML-KEM-768",
                "complete_exchange_with_kdf",
                exchange,
                validate=lambda _, result: (
                    require_equal(*result)
                )
            )


def benchmark_hybrid_signature(benchmark):

    if "ML-DSA-65" not in (
        oqs.get_enabled_sig_mechanisms()
    ):

        print("ML-DSA-65 unavailable")

        return

    private_key = ec.generate_private_key(
        ec.SECP256R1()
    )

    public_key = private_key.public_key()

    with oqs.Signature(
        "ML-DSA-65"
    ) as signer:

        with oqs.Signature(
            "ML-DSA-65"
        ) as verifier:

            pqc_public_key = (
                signer.generate_keypair()
            )

            def sign(_):

                classical = private_key.sign(
                    MESSAGE,
                    ec.ECDSA(
                        hashes.SHA256()
                    )
                )

                post_quantum = signer.sign(
                    MESSAGE
                )

                return classical, post_quantum

            def verify(signatures):

                classical, post_quantum = signatures

                try:

                    public_key.verify(
                        classical,
                        MESSAGE,
                        ec.ECDSA(
                            hashes.SHA256()
                        )
                    )

                    classical_valid = True

                except InvalidSignature:

                    classical_valid = False

                pqc_valid = verifier.verify(
                    MESSAGE,
                    post_quantum,
                    pqc_public_key
                )

                return (
                    classical_valid
                    and pqc_valid
                )

            benchmark.run(
                "hybrid",
                "ECDSA-P256+ML-DSA-65",
                "sign",
                sign,
                validate=lambda _, signatures: (
                    require_valid(
                        verify(signatures)
                    )
                ),
                message_bytes=len(MESSAGE),
                output_size=lambda signatures: (
                    sum(
                        len(signature)
                        for signature in signatures
                    )
                )
            )

            signatures = sign(None)

            benchmark.run(
                "hybrid",
                "ECDSA-P256+ML-DSA-65",
                "verify",
                lambda _: verify(signatures),
                validate=lambda _, valid: (
                    require_valid(valid)
                ),
                message_bytes=len(MESSAGE)
            )


def run(benchmark):

    benchmark_hybrid_kem(benchmark)

    benchmark_hybrid_signature(benchmark)
