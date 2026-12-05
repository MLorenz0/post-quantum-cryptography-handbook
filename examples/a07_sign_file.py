import argparse

from pathlib import Path

from a07_hybrid_firmware import (
    sign_firmware,
    MAX_FIRMWARE_SIZE
)


PRODUCT_ID = bytes.fromhex(
    "00112233445566778899aabbccddeeff"
)

HARDWARE_REVISION = 1


parser = argparse.ArgumentParser()

parser.add_argument("firmware")

parser.add_argument("version", type=int)

parser.add_argument("output")

args = parser.parse_args()


firmware_path = Path(args.firmware)

output_path = Path(args.output)


if not 0 < firmware_path.stat().st_size <= MAX_FIRMWARE_SIZE:

    raise ValueError("Invalid firmware file size")


firmware = firmware_path.read_bytes()

private_bundle = Path(
    "lab/manufacturer/signing_keys.bin"
).read_bytes()


package = sign_firmware(
    firmware,
    PRODUCT_ID,
    HARDWARE_REVISION,
    args.version,
    private_bundle
)


output_path.parent.mkdir(
    parents=True,
    exist_ok=True
)

with output_path.open("xb") as file:

    file.write(package)


print("Firmware:", firmware_path)

print("Firmware version:", args.version)

print("Original size:", len(firmware), "bytes")

print("Signed package:", output_path)

print("Package size:", len(package), "bytes")
