from a05_pqc_crypto import (
    generate_keypair,
    encrypt,
    decrypt
)


public_key, private_key = generate_keypair()

legitimate_message = (
    b"Authorised configuration: speed = 1500 RPM"
)

unauthorised_message = (
    b"Unauthorised configuration: speed = 3000 RPM"
)

# Legitimate sender encrypts a message.
legitimate_package = encrypt(
    legitimate_message,
    public_key
)

# An independent sender also possesses the public key.
unauthorised_package = encrypt(
    unauthorised_message,
    public_key
)

# Both packages are cryptographically valid.
for description, package in [
    ("Legitimate sender", legitimate_package),
    ("Independent sender", unauthorised_package)
]:

    plaintext = decrypt(
        package,
        private_key
    )

    print(description)
    print("AES-GCM authentication: PASSED")
    print("Message:", plaintext.decode())
    print()
