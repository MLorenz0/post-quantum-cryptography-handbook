from abc import ABC, abstractmethod

from dataclasses import dataclass
from typing import Any


@dataclass
class SigningKeyPair:

    public_key: Any

    private_key: Any


class KeyEstablishmentProvider(ABC):

    @property
    @abstractmethod
    def name(self):

        pass

    @abstractmethod
    def available(self):

        pass

    @abstractmethod
    def establish(self):

        """
        Return:

        initiator_secret,
        responder_secret,
        public_transcript
        """

        pass


class SignatureProvider(ABC):

    @property
    @abstractmethod
    def name(self):

        pass

    @abstractmethod
    def available(self):

        pass

    @abstractmethod
    def generate_keypair(self):

        pass

    @abstractmethod
    def sign(
        self,
        private_key,
        message
    ):

        pass

    @abstractmethod
    def verify(
        self,
        public_key,
        message,
        signature
    ):

        pass
