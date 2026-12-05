import ssl
import socket


HOST = "127.0.0.1"

PORT = 4433

SERVER_NAME = "localhost"


print("Python OpenSSL version:")

print(ssl.OPENSSL_VERSION)


context = ssl.create_default_context(
    ssl.Purpose.SERVER_AUTH,
    cafile="certs/ca.crt"
)

context.minimum_version = (
    ssl.TLSVersion.TLSv1_3
)

context.maximum_version = (
    ssl.TLSVersion.TLSv1_3
)


with socket.create_connection(
    (HOST, PORT),
    timeout=10
) as connection:

    with context.wrap_socket(
        connection,
        server_hostname=SERVER_NAME
    ) as tls_socket:

        print("TLS version:", tls_socket.version())

        print("Cipher suite:", tls_socket.cipher())

        print("Server certificate verified")

        tls_socket.sendall(
            b"GET / HTTP/1.0\r\n"
            b"Host: localhost\r\n"
            b"\r\n"
        )

        response = bytearray()

        while True:

            data = tls_socket.recv(4096)

            if not data:
                break

            response.extend(data)

        print(
            response.decode(
                "utf-8",
                errors="replace"
            )
        )
