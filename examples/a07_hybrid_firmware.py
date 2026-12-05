import struct
import hashlib
import secrets

from enum import Enum

import oqs

from cryptography.exceptions import InvalidSignature

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey
)

from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    PrivateFormat,
    NoEncryption
)


# --------------------------------------------------
# Cryptographic configuration
# --------------------------------------------------

ALGORITHM = "ML-DSA-65"

MAGIC = b"PQFS"

FORMAT_VERSION = 1

SUITE = 1

DOMAIN = b"PQC-LAB-A07-FIRMWARE-v1\x00"

ED_PUBLIC_SIZE = 32

ED_PRIVATE_SIZE = 32

ED_SIGNATURE_SIZE = 64

PQC_PUBLIC_SIZE = 1952

PQC_PRIVATE_SIZE = 4032

PQC_SIGNATURE_SIZE = 3309

PUBLIC_BUNDLE_SIZE = (
    ED_PUBLIC_SIZE + PQC_PUBLIC_SIZE
)

PRIVATE_BUNDLE_SIZE = (
    ED_PRIVATE_SIZE + PQC_PRIVATE_SIZE
)

MANIFEST = struct.Struct(
    ">4sBB16sIQQ48s"
)

MANIFEST_SIZE = MANIFEST.size

ED_OFFSET = MANIFEST_SIZE

PQC_OFFSET = (
    ED_OFFSET + ED_SIGNATURE_SIZE
)

FIRMWARE_OFFSET = (
    PQC_OFFSET + PQC_SIGNATURE_SIZE
)

PACKAGE_OVERHEAD = FIRMWARE_OFFSET

MAX_FIRMWARE_SIZE = 64 * 1024 * 1024


# --------------------------------------------------
# Trusted verification policies
# --------------------------------------------------

class Policy(Enum):

    CLASSICAL_ONLY = "classical-only"

    PQC_ONLY = "pqc-only"

    AND = "hybrid-and"

    OR = "hybrid-or"


# --------------------------------------------------
# Signing key generation
# --------------------------------------------------

def generate_keypair():

    classical_private = (
        Ed25519PrivateKey.generate()
    )

    classical_public = (
        classical_private.public_key().public_bytes(
            Encoding.Raw,
            PublicFormat.Raw
        )
    )

    classical_secret = (
        classical_private.private_bytes(
            Encoding.Raw,
            PrivateFormat.Raw,
            NoEncryption()
        )
    )

    with oqs.Signature(ALGORITHM) as signer:

        pqc_public = signer.generate_keypair()

        pqc_secret = signer.export_secret_key()

    if len(pqc_public) != PQC_PUBLIC_SIZE:

        raise RuntimeError(
            "Unexpected ML-DSA public key size"
        )

    if len(pqc_secret) != PQC_PRIVATE_SIZE:

        raise RuntimeError(
            "Unexpected ML-DSA private key size"
        )

    public_bundle = (
        classical_public + pqc_public
    )

    private_bundle = (
        classical_secret + pqc_secret
    )

    return public_bundle, private_bundle


# --------------------------------------------------
# Firmware manifest construction
# --------------------------------------------------

def build_manifest(
    firmware,
    product_id,
    hardware_revision,
    firmware_version
):

    if len(product_id) != 16:

        raise ValueError(
            "Product identifier must contain 16 bytes"
        )

    if not 0 <= hardware_revision < 2**32:

        raise ValueError(
            "Invalid hardware revision"
        )

    if not 0 < firmware_version < 2**64:

        raise ValueError(
            "Invalid firmware version"
        )

    if not 0 < len(firmware) <= MAX_FIRMWARE_SIZE:

        raise ValueError(
            "Invalid firmware size"
        )

    digest = hashlib.sha384(
        firmware
    ).digest()

    return MANIFEST.pack(
        MAGIC,
        FORMAT_VERSION,
        SUITE,
        product_id,
        hardware_revision,
        firmware_version,
        len(firmware),
        digest
    )


# --------------------------------------------------
# Independent signature generation
# --------------------------------------------------

def sign_classical(manifest, private_key):

    if len(private_key) != ED_PRIVATE_SIZE:

        raise ValueError(
            "Invalid Ed25519 private key"
        )

    key = Ed25519PrivateKey.from_private_bytes(
        private_key
    )

    return key.sign(
        DOMAIN + manifest
    )


def sign_pqc(manifest, private_key):

    if len(private_key) != PQC_PRIVATE_SIZE:

        raise ValueError(
            "Invalid ML-DSA private key"
        )

    with oqs.Signature(
        ALGORITHM,
        secret_key=private_key
    ) as signer:

        signature = signer.sign(
            DOMAIN + manifest
        )

    if len(signature) != PQC_SIGNATURE_SIZE:

        raise RuntimeError(
            "Unexpected ML-DSA signature size"
        )

    return signature


# --------------------------------------------------
# Firmware package construction
# --------------------------------------------------

def sign_firmware(
    firmware,
    product_id,
    hardware_revision,
    firmware_version,
    private_bundle
):

    if len(private_bundle) != PRIVATE_BUNDLE_SIZE:

        raise ValueError(
            "Invalid private key bundle"
        )

    manifest = build_manifest(
        firmware,
        product_id,
        hardware_revision,
        firmware_version
    )

    classical_signature = sign_classical(
        manifest,
        private_bundle[:ED_PRIVATE_SIZE]
    )

    pqc_signature = sign_pqc(
        manifest,
        private_bundle[ED_PRIVATE_SIZE:]
    )

    return (
        manifest
        + classical_signature
        + pqc_signature
        + firmware
    )


# --------------------------------------------------
# Independent signature verification
# --------------------------------------------------

def verify_classical(
    manifest,
    signature,
    public_key
):

    if len(signature) != ED_SIGNATURE_SIZE:

        return False

    if len(public_key) != ED_PUBLIC_SIZE:

        return False

    try:

        key = Ed25519PublicKey.from_public_bytes(
            public_key
        )

        key.verify(
            signature,
            DOMAIN + manifest
        )

        return True

    except (InvalidSignature, ValueError):

        return False


def verify_pqc(
    manifest,
    signature,
    public_key
):

    if len(signature) != PQC_SIGNATURE_SIZE:

        return False

    if len(public_key) != PQC_PUBLIC_SIZE:

        return False

    with oqs.Signature(ALGORITHM) as verifier:

        return bool(
            verifier.verify(
                DOMAIN + manifest,
                signature,
                public_key
            )
        )


# --------------------------------------------------
# Trusted signature acceptance policy
# --------------------------------------------------

def evaluate_policy(
    classical_valid,
    pqc_valid,
    policy
):

    if policy == Policy.CLASSICAL_ONLY:

        return classical_valid

    if policy == Policy.PQC_ONLY:

        return pqc_valid

    if policy == Policy.AND:

        return classical_valid and pqc_valid

    if policy == Policy.OR:

        return classical_valid or pqc_valid

    raise ValueError(
        "Unknown verification policy"
    )


# --------------------------------------------------
# Firmware package verification
# --------------------------------------------------

def verify_firmware(
    package,
    public_bundle,
    expected_product_id,
    expected_hardware_revision,
    installed_version,
    policy=Policy.AND
):

    if len(public_bundle) != PUBLIC_BUNDLE_SIZE:

        raise ValueError(
            "Invalid trusted public key bundle"
        )

    if not 0 <= installed_version < 2**64:

        raise ValueError(
            "Invalid installed firmware version"
        )

    if not (
        PACKAGE_OVERHEAD
        < len(package)
        <= PACKAGE_OVERHEAD + MAX_FIRMWARE_SIZE
    ):

        raise ValueError(
            "Invalid package size"
        )

    manifest = package[:MANIFEST_SIZE]

    (
        magic,
        format_version,
        suite,
        product_id,
        hardware_revision,
        firmware_version,
        firmware_size,
        expected_digest

    ) = MANIFEST.unpack(manifest)

    if magic != MAGIC:

        raise ValueError(
            "Invalid package identifier"
        )

    if format_version != FORMAT_VERSION:

        raise ValueError(
            "Unsupported manifest format"
        )

    if suite != SUITE:

        raise ValueError(
            "Unsupported cryptographic suite"
        )

    if product_id != expected_product_id:

        raise ValueError(
            "Incorrect target product"
        )

    if hardware_revision != expected_hardware_revision:

        raise ValueError(
            "Incompatible hardware revision"
        )

    if firmware_version <= installed_version:

        raise ValueError(
            "Firmware rollback or replay detected"
        )

    if not 0 < firmware_size <= MAX_FIRMWARE_SIZE:

        raise ValueError(
            "Invalid declared firmware size"
        )

    if len(package) != (
        PACKAGE_OVERHEAD + firmware_size
    ):

        raise ValueError(
            "Incorrect package length"
        )

    classical_signature = package[
        ED_OFFSET:PQC_OFFSET
    ]

    pqc_signature = package[
        PQC_OFFSET:FIRMWARE_OFFSET
    ]

    firmware = package[FIRMWARE_OFFSET:]

    actual_digest = hashlib.sha384(
        firmware
    ).digest()

    if not secrets.compare_digest(
        expected_digest,
        actual_digest
    ):

        raise ValueError(
            "Firmware digest mismatch"
        )

    classical_valid = verify_classical(
        manifest,
        classical_signature,
        public_bundle[:ED_PUBLIC_SIZE]
    )

    pqc_valid = verify_pqc(
        manifest,
        pqc_signature,
        public_bundle[ED_PUBLIC_SIZE:]
    )

    accepted = evaluate_policy(
        classical_valid,
        pqc_valid,
        policy
    )

    if not accepted:

        raise ValueError(
            "Signature verification policy not satisfied"
        )

    return {
        "firmware": firmware,
        "firmware_version": firmware_version,
        "classical_valid": classical_valid,
        "pqc_valid": pqc_valid,
        "policy": policy.value
    }
