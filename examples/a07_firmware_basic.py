import os
import hashlib

from a07_hybrid_firmware import (
    generate_keypair,
    sign_firmware,
    verify_firmware,
    PACKAGE_OVERHEAD,
    Policy
)


PRODUCT_ID = bytes.fromhex(
    "00112233445566778899aabbccddeeff"
)

HARDWARE_REVISION = 1

INSTALLED_VERSION = 1

NEW_VERSION = 2


# Generate a simulated 32 KiB firmware image.

firmware = os.urandom(
    32 * 1024
)


# Manufacturer: generate signing keys.

public_bundle, private_bundle = generate_keypair()


# Manufacturer: sign the firmware.

package = sign_firmware(
    firmware,
    PRODUCT_ID,
    HARDWARE_REVISION,
    NEW_VERSION,
    private_bundle
)


# Device: verify the received package.

result = verify_firmware(
    package,
    public_bundle,
    PRODUCT_ID,
    HARDWARE_REVISION,
    INSTALLED_VERSION,
    Policy.AND
)


print("Firmware size:", len(firmware), "bytes")

print("Public key bundle:", len(public_bundle), "bytes")

print("Private key bundle:", len(private_bundle), "bytes")

print("Package size:", len(package), "bytes")

print("Package overhead:", PACKAGE_OVERHEAD, "bytes")

print("Installed firmware version:", INSTALLED_VERSION)

print("Received firmware version:", result["firmware_version"])

print("Classical signature valid:", result["classical_valid"])

print("PQC signature valid:", result["pqc_valid"])

print("Verification policy:", result["policy"])

print(
    "Firmware SHA-384:",
    hashlib.sha384(result["firmware"]).hexdigest()
)

assert result["firmware"] == firmware

assert len(package) == (
    len(firmware) + PACKAGE_OVERHEAD
)

print("Firmware update: ACCEPTED")
