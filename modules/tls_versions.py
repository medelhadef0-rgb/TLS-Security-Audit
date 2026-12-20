
import socket
import ssl


def detect_tls_versions(hostname):

    versions = {
        "TLS 1.0": ssl.TLSVersion.TLSv1,
        "TLS 1.1": ssl.TLSVersion.TLSv1_1,
        "TLS 1.2": ssl.TLSVersion.TLSv1_2,
        "TLS 1.3": ssl.TLSVersion.TLSv1_3
    }

    results = {}

    for name, version in versions.items():

        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

            context.minimum_version = version
            context.maximum_version = version

            # Certificate verification is not the purpose
            # of this test. It is checked separately.
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            with socket.create_connection(
                (hostname, 443), timeout=10
            ) as sock:

                with context.wrap_socket(
                    sock, server_hostname=hostname
                ):
                    results[name] = "SUPPORTED"

        except ssl.SSLError as error:

            reason = getattr(error, "reason", "")

            # The server explicitly rejected the protocol version.
            if reason == "TLSV1_ALERT_PROTOCOL_VERSION":
                results[name] = "NOT_DETECTED"

            # Local OpenSSL policy or an ambiguous handshake failure.
            else:
                results[name] = "INCONCLUSIVE"

        except (OSError, ValueError):
            # Network failure or local configuration limitation.
            results[name] = "INCONCLUSIVE"

    return results
