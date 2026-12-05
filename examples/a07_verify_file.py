import argparse

from pathlib import Path

from a07_hybrid_firmware import (
    verify_firmware,
    PACKAGE_OVERHEAD,
    MAX_FIRMWARE_SIZE,
    Policy
)


PRODUCT_ID = bytes.fromhex(
    "00112233445566778899aabbccddeeff"
)

HARDWARE_REVISION = 1

TRUSTED_POLICY = Policy.AND


parser = argparse.ArgumentParser()

parser.add_argument("package")

parser.add_argument(
    "--installed-version",
    required=True,
    type=int
)

parser.add_argument(
    "--output",
    required=True
)

args = parser.parse_args()


package_path = Path(args.package)

output_path = Path(args.output)


if package_path.stat().st_size > (
    MAX_FIRMWARE_SIZE + PACKAGE_OVERHEAD
):

    raise ValueError("Package exceeds size limit")


package = package_path.read_bytes()

public_bundle = Path(
    "lab/device/trusted_keys.bin"
).read_bytes()


try:

    result = verify_firmware(
        package,
        public_bundle,
        PRODUCT_ID,
        HARDWARE_REVISION,
        args.installed_version,
        TRUSTED_POLICY
    )

except ValueError as error:

    print("Firmware update: REJECTED")

    print("Reason:", error)

    raise SystemExit(1)


output_path.parent.mkdir(
    parents=True,
    exist_ok=True
)

with output_path.open("xb") as file:

    file.write(result["firmware"])


print("Firmware update: VERIFIED")

print("Firmware version:", result["firmware_version"])

print("Classical signature:", result["classical_valid"])

print("PQC signature:", result["pqc_valid"])

print("Verified image:", output_path)
