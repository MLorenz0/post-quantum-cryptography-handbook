import os
import struct

from a07_hybrid_firmware import (
    generate_keypair,
    sign_firmware,
    verify_firmware,
    Policy,
    MANIFEST_SIZE,
    ED_OFFSET,
    PQC_OFFSET,
    FIRMWARE_OFFSET
)


PRODUCT_ID = bytes.fromhex(
    "00112233445566778899aabbccddeeff"
)

HARDWARE_REVISION = 1

INSTALLED_VERSION = 1


def modify_byte(data, offset):

    modified = bytearray(data)

    modified[offset] ^= 0x01

    return bytes(modified)


def replace_field(data, offset, replacement):

    return (
        data[:offset]
        + replacement
        + data[offset + len(replacement):]
    )


public_bundle, private_bundle = generate_keypair()

other_public, _ = generate_keypair()


firmware = os.urandom(4096)


package = sign_firmware(
    firmware,
    PRODUCT_ID,
    HARDWARE_REVISION,
    2,
    private_bundle
)


modified_both_signatures = modify_byte(
    modify_byte(package, ED_OFFSET),
    PQC_OFFSET
)


tests = [
    (
        "Original package",
        package,
        public_bundle,
        True
    ),
    (
        "Modified firmware",
        modify_byte(package, FIRMWARE_OFFSET),
        public_bundle,
        False
    ),
    (
        "Modified firmware digest",
        modify_byte(package, MANIFEST_SIZE - 1),
        public_bundle,
        False
    ),
    (
        "Modified product identifier",
        modify_byte(package, 6),
        public_bundle,
        False
    ),
    (
        "Modified hardware revision",
        modify_byte(package, 25),
        public_bundle,
        False
    ),
    (
        "Modified firmware version",
        replace_field(
            package,
            26,
            struct.pack(">Q", 3)
        ),
        public_bundle,
        False
    ),
    (
        "Modified Ed25519 signature",
        modify_byte(package, ED_OFFSET),
        public_bundle,
        False
    ),
    (
        "Modified ML-DSA signature",
        modify_byte(package, PQC_OFFSET),
        public_bundle,
        False
    ),
    (
        "Both signatures modified",
        modified_both_signatures,
        public_bundle,
        False
    ),
    (
        "Truncated package",
        package[:-1],
        public_bundle,
        False
    ),
    (
        "Unexpected trailing data",
        package + b"\x00",
        public_bundle,
        False
    ),
    (
        "Incorrect trusted public keys",
        package,
        other_public,
        False
    ),
    (
        "Unsupported suite",
        modify_byte(package, 5),
        public_bundle,
        False
    )
]


for description, data, trusted_keys, expected in tests:

    try:

        verify_firmware(
            data,
            trusted_keys,
            PRODUCT_ID,
            HARDWARE_REVISION,
            INSTALLED_VERSION,
            Policy.AND
        )

        accepted = True

    except ValueError:

        accepted = False

    passed = accepted == expected

    print(
        f"{description:<36}"
        f"Accepted: {str(accepted):<7}"
        f"Test: {'PASS' if passed else 'FAIL'}"
    )

    if not passed:

        raise RuntimeError(
            f"Unexpected result: {description}"
        )
