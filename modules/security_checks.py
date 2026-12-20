def identify_security_problems(certificate, tls_versions):

    problems = []

    if not certificate["certificate_found"]:
        problems.append("Certificate could not be retrieved")
        return problems

    # Certificate checks
    if certificate.get("expired") is True:
        problems.append("Certificate has expired")

    if certificate.get("trusted") is False:
        problems.append("Certificate is not trusted")

    if certificate.get("hostname_valid") is False:
        problems.append("Certificate hostname does not match the website")

    if certificate.get("self_signed") is True:
        problems.append("Certificate appears to be self-signed")

    # TLS 1.0 and TLS 1.1 are deprecated
    if tls_versions.get("TLS 1.0") == "SUPPORTED":
        problems.append("Deprecated TLS 1.0 is supported")

    if tls_versions.get("TLS 1.1") == "SUPPORTED":
        problems.append("Deprecated TLS 1.1 is supported")

    # Check modern TLS versions
    tls12 = tls_versions.get("TLS 1.2")
    tls13 = tls_versions.get("TLS 1.3")

    if tls12 == "NOT_DETECTED" and tls13 == "NOT_DETECTED":
        problems.append("No supported modern TLS version detected")

    elif tls12 == "INCONCLUSIVE" or tls13 == "INCONCLUSIVE":
        problems.append("Modern TLS support could not be fully verified")

    return problems
