import socket
import subprocess
import time


OPENSSL = "openssl"

HOST = "127.0.0.1"

PORT = 4433

CIPHER = "TLS_AES_256_GCM_SHA384"


SCENARIOS = [
    (
        "Classical only",
        "X25519",
        "X25519",
        True,
        "X25519"
    ),
    (
        "Hybrid only",
        "X25519MLKEM768",
        "X25519MLKEM768",
        True,
        "X25519MLKEM768"
    ),
    (
        "No common group",
        "X25519MLKEM768",
        "X25519",
        False,
        None
    ),
    (
        "Classical compatibility",
        "X25519",
        "X25519MLKEM768:X25519",
        True,
        "X25519"
    ),
    (
        "Hybrid-capable server",
        "X25519MLKEM768:X25519",
        "X25519MLKEM768",
        True,
        "X25519MLKEM768"
    )
]


def check_port_available():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((HOST, PORT))


def start_server(groups):

    command = [
        OPENSSL, "s_server",
        "-accept", f"{HOST}:{PORT}",
        "-cert", "certs/server.crt",
        "-key", "certs/server.key",
        "-tls1_3",
        "-groups", groups,
        "-ciphersuites", CIPHER,
        "-num_tickets", "0",
        "-www"
    ]

    process = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )

    deadline = time.monotonic() + 5

    while time.monotonic() < deadline:

        if process.poll() is not None:

            raise RuntimeError(
                "TLS server terminated during startup"
            )

        try:

            with socket.create_connection(
                (HOST, PORT),
                timeout=0.2
            ):

                return process

        except OSError:

            time.sleep(0.05)

    process.terminate()

    process.wait()

    raise TimeoutError("TLS server startup timed out")


def stop_server(process):

    if process.poll() is None:

        process.terminate()

        try:

            process.wait(timeout=5)

        except subprocess.TimeoutExpired:

            process.kill()

            process.wait()


def connect_client(groups):

    command = [
        OPENSSL, "s_client",
        "-connect", f"{HOST}:{PORT}",
        "-servername", "localhost",
        "-verify_hostname", "localhost",
        "-verify_return_error",
        "-CAfile", "certs/ca.crt",
        "-tls1_3",
        "-groups", groups,
        "-ciphersuites", CIPHER,
        "-brief"
    ]

    result = subprocess.run(
        command,
        input="",
        capture_output=True,
        text=True,
        timeout=10
    )

    output = result.stdout + result.stderr

    return result.returncode, output


def extract_group(output):

    for line in output.splitlines():

        if line.startswith("Negotiated TLS1.3 group:"):

            return line.split(":", 1)[1].strip()

        if line.startswith("Peer Temp Key:"):

            return line.split(":", 1)[1].split(",")[0].strip()

    return None

def main():
    for name, server_groups, client_groups, expected, group in SCENARIOS:

        check_port_available()

        server = start_server(server_groups)

        try:

            returncode, output = connect_client(
                client_groups
            )

            connected = (
                returncode == 0
                and "CONNECTION ESTABLISHED" in output
                and "Verification: OK" in output
            )

            negotiated_group = extract_group(output)

            passed = connected == expected

            if connected and expected:

                passed = passed and (
                    negotiated_group is not None
                    and negotiated_group.lower() == group.lower()
                )

            print(name)

            print("  Server groups:", server_groups)

            print("  Client groups:", client_groups)

            print("  Connected:", connected)

            print("  Negotiated group:", negotiated_group)

            print("  Test:", "PASS" if passed else "FAIL")

            if not passed:

                print(output)

                raise RuntimeError(
                    "Unexpected TLS negotiation result"
                )

        finally:

            stop_server(server)

if __name__ == "__main__":
    main()