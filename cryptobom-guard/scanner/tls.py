import socket
import ssl


def _name_parts(value):
    return [[key, item] for group in value or [] for key, item in group]


def fingerprint_endpoint(host: str, port: int = 443, server_name: str | None = None, timeout: float = 5.0):
    context = ssl.create_default_context()
    target_name = server_name or host
    with socket.create_connection((host, port), timeout=timeout) as raw_socket:
        with context.wrap_socket(raw_socket, server_hostname=target_name) as connection:
            certificate = connection.getpeercert()
            cipher = connection.cipher() or (None, None, None)
            return {
                "host": host,
                "port": port,
                "serverName": target_name,
                "tlsVersion": connection.version(),
                "cipher": {"name": cipher[0], "protocol": cipher[1], "bits": cipher[2]},
                "alpn": connection.selected_alpn_protocol(),
                "peer": {
                    "subject": _name_parts(certificate.get("subject")),
                    "issuer": _name_parts(certificate.get("issuer")),
                    "notBefore": certificate.get("notBefore"),
                    "notAfter": certificate.get("notAfter"),
                },
            }
