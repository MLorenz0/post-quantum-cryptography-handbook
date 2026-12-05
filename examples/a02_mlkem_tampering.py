import oqs
import secrets

ALGORITHM = "ML-KEM-768"

with oqs.KeyEncapsulation(ALGORITHM) as alice:

    public_key = alice.generate_keypair()

    with oqs.KeyEncapsulation(ALGORITHM) as bob:

        ciphertext, original_secret = (
            bob.encap_secret(public_key)
        )

    # Decapsulate the original ciphertext.
    valid_secret = alice.decap_secret(ciphertext)

    # Modify one bit of the ciphertext.
    modified_ciphertext = bytearray(ciphertext)
    modified_ciphertext[0] ^= 0x01

    modified_ciphertext = bytes(
        modified_ciphertext
    )

    # Decapsulate the modified ciphertext.
    modified_secret = alice.decap_secret(
        modified_ciphertext
    )

    # Repeat the modified decapsulation.
    repeated_secret = alice.decap_secret(
        modified_ciphertext
    )

    print(
        "Original ciphertext size:",
        len(ciphertext),
        "bytes"
    )

    print(
        "Modified ciphertext size:",
        len(modified_ciphertext),
        "bytes"
    )

    print(
        "Original decapsulation matches:",
        secrets.compare_digest(
            original_secret,
            valid_secret
        )
    )

    print(
        "Modified decapsulation matches:",
        secrets.compare_digest(
            original_secret,
            modified_secret
        )
    )

    print(
        "Modified shared secret size:",
        len(modified_secret),
        "bytes"
    )

    print(
        "Repeated modified decapsulation matches:",
        secrets.compare_digest(
            modified_secret,
            repeated_secret
        )
    )
