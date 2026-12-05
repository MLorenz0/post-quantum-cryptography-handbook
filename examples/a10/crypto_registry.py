from crypto_providers import (
    X25519Provider,
    MLKEMProvider,
    HybridKEMProvider,
    ECDSAProvider,
    MLDSAProvider,
    HybridSignatureProvider
)


class ProviderUnavailableError(
    RuntimeError
):

    pass


class CryptoRegistry:

    def __init__(self):

        self.key_establishment = {}

        self.signatures = {}

    def register_key_establishment(
        self,
        provider
    ):

        if provider.name in (
            self.key_establishment
        ):

            raise ValueError(
                "Provider already registered"
            )

        self.key_establishment[
            provider.name
        ] = provider

    def register_signature(
        self,
        provider
    ):

        if provider.name in (
            self.signatures
        ):

            raise ValueError(
                "Provider already registered"
            )

        self.signatures[
            provider.name
        ] = provider

    def get_key_establishment(
        self,
        name
    ):

        provider = (
            self.key_establishment.get(
                name
            )
        )

        if (
            provider is None
            or not provider.available()
        ):

            raise ProviderUnavailableError(
                f"Unavailable provider: {name}"
            )

        return provider

    def get_signature(
        self,
        name
    ):

        provider = self.signatures.get(
            name
        )

        if (
            provider is None
            or not provider.available()
        ):

            raise ProviderUnavailableError(
                f"Unavailable provider: {name}"
            )

        return provider

    def capabilities(self):

        return {
            "key_establishment": {
                name: provider.available()
                for name, provider in
                self.key_establishment.items()
            },

            "signatures": {
                name: provider.available()
                for name, provider in
                self.signatures.items()
            }
        }


def create_registry():

    registry = CryptoRegistry()

    x25519 = X25519Provider()

    mlkem = MLKEMProvider(
        "ML-KEM-768"
    )

    ecdsa = ECDSAProvider()

    mldsa = MLDSAProvider(
        "ML-DSA-65"
    )

    registry.register_key_establishment(
        x25519
    )

    registry.register_key_establishment(
        mlkem
    )

    registry.register_key_establishment(
        HybridKEMProvider(
            x25519,
            mlkem
        )
    )

    registry.register_signature(
        ecdsa
    )

    registry.register_signature(
        mldsa
    )

    registry.register_signature(
        HybridSignatureProvider(
            ecdsa,
            mldsa
        )
    )

    return registry
