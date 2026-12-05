import hashlib
import os
import secrets

from cryptography.hazmat.primitives import (
    hashes
)

from cryptography.hazmat.primitives.kdf.hkdf import (
    HKDF
)

from cryptography.hazmat.primitives.ciphers.aead import (
    AESGCM
)

from crypto_providers import (
    encode_parts
)


def derive_session_key(
    secret,
    salt,
    context
):

    return HKDF(
        algorithm=hashes.SHA384(),
        length=32,
        salt=salt,
        info=context
    ).derive(secret)


def signature_size(signature):

    if isinstance(
        signature,
        tuple
    ):

        return sum(
            len(component)
            for component in signature
        )

    return len(signature)


class SecureApplication:

    def __init__(
        self,
        registry,
        policy_manager
    ):

        self.registry = registry

        self.policy_manager = (
            policy_manager
        )

    def execute(
        self,
        message
    ):

        policy = (
            self.policy_manager.current
        )

        kem = (
            self.registry.get_key_establishment(
                policy.key_establishment
            )
        )

        signature_provider = (
            self.registry.get_signature(
                policy.signature
            )
        )

        first, second, transcript = (
            kem.establish()
        )

        if not secrets.compare_digest(
            first,
            second
        ):

            raise RuntimeError(
                "Key establishment failed"
            )

        salt = os.urandom(48)

        transaction_id = os.urandom(16)

        context = encode_parts(
            b"CryptoAgilityDemo-v1",
            policy.to_bytes(),
            hashlib.sha384(
                transcript
            ).digest(),
            salt,
            transaction_id
        )

        sender_key = derive_session_key(
            first,
            salt,
            context
        )

        recipient_key = derive_session_key(
            second,
            salt,
            context
        )

        if not secrets.compare_digest(
            sender_key,
            recipient_key
        ):

            raise RuntimeError(
                "Session key mismatch"
            )

        signing_keys = (
            signature_provider.generate_keypair()
        )

        signed_message = encode_parts(
            b"CryptoAgilityDemo-Signature-v1",
            context,
            message
        )

        signature = (
            signature_provider.sign(
                signing_keys.private_key,
                signed_message
            )
        )

        nonce = os.urandom(12)

        ciphertext = AESGCM(
            sender_key
        ).encrypt(
            nonce,
            message,
            context
        )

        recovered = AESGCM(
            recipient_key
        ).decrypt(
            nonce,
            ciphertext,
            context
        )

        recovered_signed_message = (
            encode_parts(
                b"CryptoAgilityDemo-Signature-v1",
                context,
                recovered
            )
        )

        valid = (
            signature_provider.verify(
                signing_keys.public_key,
                recovered_signed_message,
                signature
            )
        )

        if not valid:

            raise RuntimeError(
                "Signature verification failed"
            )

        if recovered != message:

            raise RuntimeError(
                "Application message mismatch"
            )

        return {
            "policy_version":
                policy.version,

            "profile":
                policy.profile,

            "key_establishment":
                kem.name,

            "signature":
                signature_provider.name,

            "encryption":
                policy.encryption,

            "message_bytes":
                len(message),

            "ciphertext_bytes":
                len(ciphertext),

            "signature_bytes":
                signature_size(signature),

            "signature_valid":
                valid,

            "message_recovered":
                True
        }
