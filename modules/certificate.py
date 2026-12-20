
import socket
import ssl
import hashlib
import subprocess
from datetime import datetime, timezone


def analyse_certificate(hostname):

    result = {
        "website": hostname,
        "certificate_found": False,
        "subject": None,
        "issuer": None,
        "not_before": None,
        "not_after": None,
        "expired": None,
        "trusted": False,
        "hostname_valid": None,
        "fingerprint": None,
        "self_signed": None,
        "error": None
    }

    try:
        # 1. Retrieve the certificate without verification
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        with socket.create_connection(
            (hostname, 443), timeout=10
        ) as sock:

            with context.wrap_socket(
                sock, server_hostname=hostname
            ) as tls:

                certificate = tls.getpeercert(binary_form=True)
                cert_info = ssl._ssl._test_decode_cert_from_bio if False else None

        result["certificate_found"] = True

        # 2. Calculate SHA-256 fingerprint
        result["fingerprint"] = hashlib.sha256(
            certificate
        ).hexdigest().upper()

        # 3. Extract certificate information using OpenSSL
        import subprocess

        command = [
            "openssl", "x509",
            "-inform", "DER",
            "-noout",
            "-subject",
            "-issuer",
            "-startdate",
            "-enddate"
        ]

        output = subprocess.run(
            command,
            input=certificate,
            capture_output=True,
            timeout=10
        )

        if output.returncode != 0:
            raise RuntimeError("Certificate analysis failed")

        for line in output.stdout.decode(
            "utf-8", errors="replace"
        ).splitlines():

            key, separator, value = line.partition("=")

            if not separator:
                continue

            value = value.strip()

            if key == "subject":
                result["subject"] = value

            elif key == "issuer":
                result["issuer"] = value

            elif key == "notBefore":
                result["not_before"] = value

            elif key == "notAfter":
                result["not_after"] = value

        # 4. Check expiration
        if not result["not_after"]:
            raise RuntimeError("Expiration date unavailable")

        expiration = ssl.cert_time_to_seconds(
            result["not_after"]
        )

        result["expired"] = (
            expiration < datetime.now(timezone.utc).timestamp()
        )

        # 5. Check self-signed certificate (subject/issuer comparison)
        result["self_signed"] = (
            result["subject"] == result["issuer"]
        )

        # 6. Verify trust chain and hostname separately
        verified_context = ssl.create_default_context()

        with socket.create_connection(
            (hostname, 443), timeout=10
        ) as sock:

            with verified_context.wrap_socket(
                sock, server_hostname=hostname
            ):
                result["trusted"] = True
                result["hostname_valid"] = True

    except ssl.SSLCertVerificationError as error:

        result["trusted"] = False
        result["hostname_valid"] = (
            False if "hostname" in str(error).lower()
            else None
        )
        result["error"] = str(error)

    except (OSError, ssl.SSLError, subprocess.SubprocessError,
            RuntimeError, ValueError) as error:

        result["error"] = str(error)

    return result

