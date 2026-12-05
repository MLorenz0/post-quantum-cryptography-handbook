import os

from pathlib import Path

from a07_hybrid_firmware import (
    generate_keypair
)


MANUFACTURER = Path("lab/manufacturer")

DEVICE = Path("lab/device")

DISTRIBUTION = Path("lab/distribution")


MANUFACTURER.mkdir(
    parents=True,
    exist_ok=True
)

DEVICE.mkdir(
    parents=True,
    exist_ok=True
)

DISTRIBUTION.mkdir(
    parents=True,
    exist_ok=True
)


private_path = MANUFACTURER / "signing_keys.bin"

public_path = DEVICE / "trusted_keys.bin"


if private_path.exists() or public_path.exists():

    raise FileExistsError(
        "Keys already provisioned"
    )


public_bundle, private_bundle = generate_keypair()


# Create the private key file with restrictive
# permissions on POSIX operating systems.

fd = os.open(
    private_path,
    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
    0o600
)

with os.fdopen(fd, "wb") as file:

    file.write(private_bundle)


with public_path.open("xb") as file:

    file.write(public_bundle)


print("Manufacturer signing keys:", private_path)

print("Device trusted verification keys:", public_path)

print("Laboratory provisioning completed")
