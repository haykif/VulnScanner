import requests

from config import (
    SECURITY_HEADERS,
    USER_AGENT
)


# ==============================
# ANALYSE HTTP
# ==============================

def analyze_http(url):
    """
    Analyse de sécurité HTTP/HTTPS.
    """

    results = {
        "url": url,
        "status_code": None,
        "server": None,
        "headers": {},
        "missing_security_headers": [],
        "technologies": [],
        "security_issues": []
    }

    try:

        response = requests.get(

            url,

            headers={
                "User-Agent": USER_AGENT
            },

            timeout=5,

            verify=False,

            allow_redirects=True
        )

        # ======================
        # STATUS CODE
        # ======================

        results["status_code"] = response.status_code

        # ======================
        # HEADERS
        # ======================

        results["headers"] = dict(response.headers)

        # ======================
        # SERVER
        # ======================

        server = response.headers.get("Server")

        if server:
            results["server"] = server

        # ======================
        # HEADERS SÉCURITÉ
        # ======================

        for header in SECURITY_HEADERS:

            if header not in response.headers:

                results[
                    "missing_security_headers"
                ].append(header)

        # ======================
        # TECHNOLOGIES WEB
        # ======================

        powered_by = response.headers.get(
            "X-Powered-By"
        )

        if powered_by:

            results["technologies"].append(
                powered_by
            )

        aspnet = response.headers.get(
            "X-AspNet-Version"
        )

        if aspnet:

            results["technologies"].append(
                f"ASP.NET {aspnet}"
            )

        # ======================
        # ANALYSE COOKIES
        # ======================

        cookies = response.cookies

        for cookie in cookies:

            if not cookie.secure:

                results["security_issues"].append(
                    f"Cookie non sécurisé : {cookie.name}"
                )

        # ======================
        # VERSION SERVER EXPOSÉE
        # ======================

        if server:

            lower_server = server.lower()

            if "/" in lower_server:

                results["security_issues"].append(
                    "Version serveur exposée."
                )

        # ======================
        # HTTP AU LIEU HTTPS
        # ======================

        if url.startswith("http://"):

            results["security_issues"].append(
                "Le site utilise HTTP non sécurisé."
            )

        return results

    except requests.exceptions.SSLError:

        results["security_issues"].append(
            "Erreur SSL/TLS."
        )

    except requests.exceptions.Timeout:

        results["security_issues"].append(
            "Timeout HTTP."
        )

    except Exception as e:

        results["security_issues"].append(
            f"Erreur : {str(e)}"
        )

    return results


# ==============================
# AFFICHAGE
# ==============================

def print_http_results(results):

    print("\n========== HTTP ANALYSIS ==========\n")

    print(f"URL : {results['url']}")
    print(f"Status Code : {results['status_code']}")

    if results["server"]:
        print(f"Server : {results['server']}")

    technologies = results.get(
        "technologies",
        []
    )

    if technologies:

        print("\nTechnologies détectées :")

        for tech in technologies:
            print(f"  - {tech}")

    missing = results.get(
        "missing_security_headers",
        []
    )

    if missing:

        print("\nHeaders de sécurité manquants :")

        for header in missing:
            print(f"  - {header}")

    issues = results.get(
        "security_issues",
        []
    )

    if issues:

        print("\nProblèmes détectés :")

        for issue in issues:
            print(f"  - {issue}")

    else:

        print("\nAucun problème HTTP détecté.")