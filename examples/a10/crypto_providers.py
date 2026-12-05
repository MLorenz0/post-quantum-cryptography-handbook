import oqs

from cryptography.exceptions import (
    InvalidSignature
)

from cryptography.hazmat.primitives import (
    hashes,
    serialization
)

from cryptography.hazmat.primitives.asymmetric import (
    ec,
    x25519
)

from crypto_interfaces import (
    KeyEstablishmentProvider,
    SignatureProvider,
    SigningKeyPair
)


def encode_parts(*parts):

    """
    Length-prefixed encoding.

    Prevents ambiguity when combining
    multiple variable-length values.
    """

    return b"".join(
        len(part).to_bytes(4, "big") + part
        for part in parts
    )


class X25519Provider(
    KeyEstablishmentProvider
):

    @property
    def name(self):

        return "X25519"

    def available(self):

        return True

    def establish(self):

        initiator = (
            x25519.X25519PrivateKey.generate()
        )

        responder = (
            x25519.X25519PrivateKey.generate()
        )

        initiator_public = (
            initiator.public_key()
        )

        responder_public = (
            responder.public_key()
        )

        first = initiator.exchange(
            responder_public
        )

        second = responder.exchange(
            initiator_public
        )

        first_public_bytes = (
            initiator_public.public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw
            )
        )

        second_public_bytes = (
            responder_public.public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw
            )
        )

        transcript = encode_parts(
            self.name.encode(),
            first_public_bytes,
            second_public_bytes
        )

        return first, second, transcript


class MLKEMProvider(
    KeyEstablishmentProvider
):

    def __init__(
        self,
        algorithm="ML-KEM-768"
    ):

        self.algorithm = algorithm

    @property
    def name(self):

        return self.algorithm

    def available(self):

        return self.algorithm in (
            oqs.get_enabled_kem_mechanisms()
        )

    def establish(self):

        if not self.available():

            raise RuntimeError(
                "ML-KEM provider unavailable"
            )

        with oqs.KeyEncapsulation(
            self.algorithm
        ) as recipient:

            public_key = (
                recipient.generate_keypair()
            )

            with oqs.KeyEncapsulation(
                self.algorithm
            ) as sender:

                ciphertext, sender_secret = (
                    sender.encap_secret(
                        public_key
                    )
                )

            recipient_secret = (
                recipient.decap_secret(
                    ciphertext
                )
            )

        transcript = encode_parts(
            self.name.encode(),
            public_key,
            ciphertext
        )

        return (
            sender_secret,
            recipient_secret,
            transcript
        )


class HybridKEMProvider(
    KeyEstablishmentProvider
):

    def __init__(
        self,
        classical,
        post_quantum
    ):

        self.classical = classical

        self.post_quantum = post_quantum

    @property
    def name(self):

        return (
            self.classical.name
            + "+"
            + self.post_quantum.name
        )

    def available(self):

        return (
            self.classical.available()
            and self.post_quantum.available()
        )

    def establish(self):

        if not self.available():

            raise RuntimeError(
                "Hybrid provider unavailable"
            )

        classical_first, classical_second, classical_transcript = (
            self.classical.establish()
        )

        pqc_first, pqc_second, pqc_transcript = (
            self.post_quantum.establish()
        )

        first = encode_parts(
            classical_first,
            pqc_first
        )

        second = encode_parts(
            classical_second,
            pqc_second
        )

        transcript = encode_parts(
            self.name.encode(),
            classical_transcript,
            pqc_transcript
        )

        return first, second, transcript


class ECDSAProvider(
    SignatureProvider
):

    @property
    def name(self):

        return "ECDSA-P256"

    def available(self):

        return True

    def generate_keypair(self):

        private_key = ec.generate_private_key(
            ec.SECP256R1()
        )

        return SigningKeyPair(
            public_key=private_key.public_key(),
            private_key=private_key
        )

    def sign(
        self,
        private_key,
        message
    ):

        return private_key.sign(
            message,
            ec.ECDSA(
                hashes.SHA256()
            )
        )

    def verify(
        self,
        public_key,
        message,
        signature
    ):

        try:

            public_key.verify(
                signature,
                message,
                ec.ECDSA(
                    hashes.SHA256()
                )
            )

            return True

        except InvalidSignature:

            return False


class MLDSAProvider(
    SignatureProvider
):

    def __init__(
        self,
        algorithm="ML-DSA-65"
    ):

        self.algorithm = algorithm

    @property
    def name(self):

        return self.algorithm

    def available(self):

        return self.algorithm in (
            oqs.get_enabled_sig_mechanisms()
        )

    def generate_keypair(self):

        if not self.available():

            raise RuntimeError(
                "Signature provider unavailable"
            )

        with oqs.Signature(
            self.algorithm
        ) as signer:

            public_key = (
                signer.generate_keypair()
            )

            private_key = (
                signer.export_secret_key()
            )

        return SigningKeyPair(
            public_key=public_key,
            private_key=private_key
        )

    def sign(
        self,
        private_key,
        message
    ):

        with oqs.Signature(
            self.algorithm,
            secret_key=private_key
        ) as signer:

            return signer.sign(
                message
            )

    def verify(
        self,
        public_key,
        message,
        signature
    ):

        with oqs.Signature(
            self.algorithm
        ) as verifier:

            return verifier.verify(
                message,
                signature,
                public_key
            )


class HybridSignatureProvider(
    SignatureProvider
):

    def __init__(
        self,
        classical,
        post_quantum
    ):

        self.classical = classical

        self.post_quantum = post_quantum

    @property
    def name(self):

        return (
            self.classical.name
            + "+"
            + self.post_quantum.name
        )

    def available(self):

        return (
            self.classical.available()
            and self.post_quantum.available()
        )

    def generate_keypair(self):

        if not self.available():

            raise RuntimeError(
                "Hybrid signature provider unavailable"
            )

        classical_keys = (
            self.classical.generate_keypair()
        )

        pqc_keys = (
            self.post_quantum.generate_keypair()
        )

        return SigningKeyPair(
            public_key=(
                classical_keys.public_key,
                pqc_keys.public_key
            ),
            private_key=(
                classical_keys.private_key,
                pqc_keys.private_key
            )
        )

    def sign(
        self,
        private_key,
        message
    ):

        classical_key, pqc_key = private_key

        classical_signature = (
            self.classical.sign(
                classical_key,
                message
            )
        )

        pqc_signature = (
            self.post_quantum.sign(
                pqc_key,
                message
            )
        )

        return (
            classical_signature,
            pqc_signature
        )

    def verify(
        self,
        public_key,
        message,
        signature
    ):

        if not isinstance(
            signature,
            tuple
        ):

            return False

        if len(signature) != 2:

            return False

        classical_key, pqc_key = public_key

        classical_signature, pqc_signature = (
            signature
        )

        classical_valid = (
            self.classical.verify(
                classical_key,
                message,
                classical_signature
            )
        )

        pqc_valid = (
            self.post_quantum.verify(
                pqc_key,
                message,
                pqc_signature
            )
        )

        return (
            classical_valid
            and pqc_valid
        )
