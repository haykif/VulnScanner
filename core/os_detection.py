import socket
import platform
import subprocess
import re


# ==============================
# TTL FINGERPRINTING
# ==============================

def get_ttl(ip):
    """
    Récupère le TTL via ping.
    """

    system = platform.system().lower()

    try:

        if system == "windows":

            command = [
                "ping",
                "-n",
                "1",
                ip
            ]

        else:

            command = [
                "ping",
                "-c",
                "1",
                ip
            ]

        result = subprocess.check_output(
            command,
            stderr=subprocess.DEVNULL
        ).decode()

        ttl_match = re.search(
            r"ttl[=|:](\d+)",
            result,
            re.IGNORECASE
        )

        if ttl_match:
            return int(ttl_match.group(1))

    except:
        pass

    return None


# ==============================
# DÉTECTION VIA TTL
# ==============================

def detect_os_by_ttl(ttl):
    """
    Détection approximative OS via TTL.
    """

    if ttl is None:
        return None

    if ttl <= 64:
        return "Linux/Unix"

    if ttl <= 128:
        return "Windows"

    if ttl <= 255:
        return "Cisco/Network Device"

    return None


# ==============================
# DÉTECTION VIA BANNIÈRE
# ==============================

def detect_os_by_banner(banner):
    """
    Détection OS via bannière.
    """

    if not banner:
        return None

    banner = banner.lower()

    signatures = {

        "Ubuntu Linux": [
            "ubuntu"
        ],

        "Debian Linux": [
            "debian"
        ],

        "CentOS Linux": [
            "centos"
        ],

        "RedHat Linux": [
            "redhat",
            "rhel"
        ],

        "Windows": [
            "windows",
            "microsoft"
        ],

        "FreeBSD": [
            "freebsd"
        ],

        "OpenBSD": [
            "openbsd"
        ],

        "Cisco IOS": [
            "cisco"
        ]
    }

    for os_name, keywords in signatures.items():

        for keyword in keywords:

            if keyword in banner:
                return os_name

    return None


# ==============================
# DÉTECTION GLOBALE
# ==============================

def detect_os(ip, banners=None):
    """
    Détection complète OS.
    """

    results = {
        "ip": ip,
        "ttl": None,
        "ttl_guess": None,
        "banner_guess": None,
        "final_guess": None
    }

    # ======================
    # TTL
    # ======================

    ttl = get_ttl(ip)

    results["ttl"] = ttl

    ttl_guess = detect_os_by_ttl(ttl)

    results["ttl_guess"] = ttl_guess

    # ======================
    # BANNERS
    # ======================

    if banners:

        for banner in banners:

            banner_guess = detect_os_by_banner(
                banner
            )

            if banner_guess:

                results["banner_guess"] = banner_guess

                break

    # ======================
    # RÉSULTAT FINAL
    # ======================

    if results["banner_guess"]:

        results["final_guess"] = (
            results["banner_guess"]
        )

    else:

        results["final_guess"] = (
            results["ttl_guess"]
        )

    return results


# ==============================
# AFFICHAGE
# ==============================

def print_os_detection(results):

    print("\n========== OS DETECTION ==========\n")

    print(f"IP : {results['ip']}")
    print(f"TTL : {results['ttl']}")

    print(
        f"TTL Guess : "
        f"{results['ttl_guess']}"
    )

    print(
        f"Banner Guess : "
        f"{results['banner_guess']}"
    )

    print(
        f"\nOS Probable : "
        f"{results['final_guess']}"
    )