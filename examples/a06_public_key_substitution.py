from cryptography.exceptions import InvalidTag

from a06_hybrid_crypto import (
    generate_keypair,
    encrypt,
    decrypt
)


MESSAGE = b"Confidential industrial data"

# Legitimate recipient.
alice_public, alice_private = generate_keypair()

# Independent attacker key bundle.
attacker_public, attacker_private = generate_keypair()

# Sender receives a substituted public key bundle.
received_public_bundle = attacker_public

# Sender encrypts using the substituted keys.
package = encrypt(
    MESSAGE,
    received_public_bundle
)

# Attacker possesses the corresponding private keys.
attacker_plaintext = decrypt(
    package,
    attacker_public,
    attacker_private
)

print(
    "Attacker recovered message:",
    attacker_plaintext.decode()
)

# Legitimate recipient attempts decryption.
try:

    decrypt(
        package,
        alice_public,
        alice_private
    )

except (InvalidTag, ValueError):

    print("Legitimate recipient: DECRYPTION FAILED")

else:

    raise RuntimeError(
        "Unexpected decryption success"
    )
