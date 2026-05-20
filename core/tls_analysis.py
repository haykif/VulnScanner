import ssl
import socket
from datetime import datetime

from config import SOCKET_TIMEOUT


# ==============================
# ANALYSE TLS
# ==============================

def analyze_tls(host, port=443):
    """
    Analyse SSL/TLS d'un serveur.
    """

    results = {
        "host": host,
        "port": port,
        "tls_version": None,
        "cipher": None,
        "certificate": {},
        "security_issues": []
    }

    try:

        context = ssl.create_default_context()

        with socket.create_connection(
            (host, port),
            timeout=SOCKET_TIMEOUT
        ) as sock:

            with context.wrap_socket(
                sock,
                server_hostname=host
            ) as ssock:

                # ======================
                # VERSION TLS
                # ======================

                tls_version = ssock.version()

                results["tls_version"] = tls_version

                # ======================
                # CIPHER SUITE
                # ======================

                cipher = ssock.cipher()

                if cipher:
                    results["cipher"] = {
                        "name": cipher[0],
                        "protocol": cipher[1],
                        "bits": cipher[2]
                    }

                # ======================
                # CERTIFICAT
                # ======================

                cert = ssock.getpeercert()

                results["certificate"] = {

                    "subject": dict(
                        x[0] for x in cert.get("subject", [])
                    ),

                    "issuer": dict(
                        x[0] for x in cert.get("issuer", [])
                    ),

                    "serial_number": cert.get("serialNumber"),

                    "not_before": cert.get("notBefore"),

                    "not_after": cert.get("notAfter")
                }

                # ======================
                # ANALYSE EXPIRATION
                # ======================

                not_after = cert.get("notAfter")

                if not_after:

                    expiration_date = datetime.strptime(
                        not_after,
                        "%b %d %H:%M:%S %Y %Z"
                    )

                    remaining_days = (
                        expiration_date - datetime.utcnow()
                    ).days

                    results["certificate"]["days_remaining"] = remaining_days

                    if remaining_days < 30:
                        results["security_issues"].append(
                            "Le certificat expire bientôt."
                        )

                    if remaining_days < 0:
                        results["security_issues"].append(
                            "Le certificat est expiré."
                        )

                # ======================
                # ANALYSE VERSION TLS
                # ======================

                if tls_version in ["TLSv1", "TLSv1.1"]:

                    results["security_issues"].append(
                        f"Version TLS obsolète détectée : {tls_version}"
                    )

                # ======================
                # ANALYSE CIPHER
                # ======================

                if cipher:

                    cipher_name = cipher[0].lower()

                    weak_keywords = [
                        "rc4",
                        "des",
                        "3des",
                        "md5"
                    ]

                    for keyword in weak_keywords:

                        if keyword in cipher_name:

                            results["security_issues"].append(
                                f"Cipher faible détecté : {cipher[0]}"
                            )

                return results

    except ssl.SSLError as e:

        results["security_issues"].append(
            f"Erreur SSL : {str(e)}"
        )

    except socket.timeout:

        results["security_issues"].append(
            "Timeout TLS"
        )

    except Exception as e:

        results["security_issues"].append(
            f"Erreur : {str(e)}"
        )

    return results


# ==============================
# AFFICHAGE
# ==============================

def print_tls_results(results):

    print("\n========== TLS ANALYSIS ==========\n")

    print(f"Host : {results['host']}")
    print(f"Port : {results['port']}")

    print(f"\nTLS Version : {results['tls_version']}")

    cipher = results.get("cipher")

    if cipher:

        print("\nCipher Suite :")
        print(f"  Name     : {cipher['name']}")
        print(f"  Protocol : {cipher['protocol']}")
        print(f"  Bits     : {cipher['bits']}")

    cert = results.get("certificate", {})

    if cert:

        print("\nCertificate :")

        subject = cert.get("subject", {})
        issuer = cert.get("issuer", {})

        print(f"  Subject : {subject}")
        print(f"  Issuer  : {issuer}")

        print(f"  Valid From : {cert.get('not_before')}")
        print(f"  Valid To   : {cert.get('not_after')}")

        if "days_remaining" in cert:

            print(
                f"  Remaining Days : "
                f"{cert['days_remaining']}"
            )

    issues = results.get("security_issues", [])

    if issues:

        print("\nSecurity Issues :")

        for issue in issues:
            print(f"  - {issue}")

    else:

        print("\nAucun problème TLS détecté.")