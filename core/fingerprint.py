import re


# ==============================
# SIGNATURES DE FINGERPRINTING
# ==============================

FINGERPRINTS = {

    "Apache": [
        r"Apache/?([0-9.]+)?"
    ],

    "nginx": [
        r"nginx/?([0-9.]+)?"
    ],

    "OpenSSH": [
        r"OpenSSH[_-]?([0-9.p]+)?"
    ],

    "Microsoft-IIS": [
        r"Microsoft-IIS/?([0-9.]+)?"
    ],

    "PHP": [
        r"PHP/?([0-9.]+)?"
    ],

    "Postfix": [
        r"Postfix"
    ],

    "Exim": [
        r"Exim"
    ],

    "vsFTPd": [
        r"vsFTPd\s([0-9.]+)"
    ]
}


# ==============================
# DÉTECTION OS
# ==============================

def detect_os(banner):
    """
    Détection système d'exploitation.
    """

    if not banner:
        return None

    banner = banner.lower()

    if "ubuntu" in banner:
        return "Ubuntu Linux"

    if "debian" in banner:
        return "Debian Linux"

    if "centos" in banner:
        return "CentOS Linux"

    if "windows" in banner:
        return "Windows"

    if "microsoft" in banner:
        return "Windows"

    if "freebsd" in banner:
        return "FreeBSD"

    return None


# ==============================
# FINGERPRINT D'UN SERVICE
# ==============================

def fingerprint_service(banner):
    """
    Analyse une bannière et détecte :
    - logiciel
    - version
    """

    if not banner:
        return None

    results = []

    for software, patterns in FINGERPRINTS.items():

        for pattern in patterns:

            match = re.search(
                pattern,
                banner,
                re.IGNORECASE
            )

            if match:

                version = None

                if match.groups():
                    version = match.group(1)

                results.append({
                    "software": software,
                    "version": version
                })

    return results


# ==============================
# ANALYSE COMPLÈTE
# ==============================

def analyze_fingerprint(port_info):
    """
    Analyse complète d'un port.
    """

    banner = port_info.get("banner")

    software = fingerprint_service(banner)

    operating_system = detect_os(banner)

    return {
        "port": port_info["port"],
        "service": port_info["service"],
        "banner": banner,
        "fingerprints": software,
        "os": operating_system
    }