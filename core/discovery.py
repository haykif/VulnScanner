import socket
import subprocess
import platform
from concurrent.futures import ThreadPoolExecutor

from config import MAX_THREADS


# ==============================
# PING D'UN HOST
# ==============================

def ping_host(ip):
    """
    Vérifie si une machine répond au ping.
    """

    system = platform.system().lower()

    if system == "windows":
        command = ["ping", "-n", "1", "-w", "1000", ip]
    else:
        command = ["ping", "-c", "1", "-W", "1", ip]

    result = subprocess.run(
        command,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )

    return result.returncode == 0


# ==============================
# RÉSOLUTION DNS
# ==============================

def resolve_hostname(ip):
    """
    Résout le hostname d'une IP.
    """

    try:
        hostname = socket.gethostbyaddr(ip)[0]
        return hostname
    except:
        return None


# ==============================
# SCAN D'UN HOST
# ==============================

def scan_host(ip):
    """
    Scan un hôte unique.
    """

    if ping_host(ip):
        hostname = resolve_hostname(ip)

        return {
            "ip": ip,
            "hostname": hostname,
            "alive": True
        }

    return None


# ==============================
# GÉNÉRATION D'IP
# ==============================

def generate_ips(network):
    """
    Génère les IP d'un /24.
    Exemple : 192.168.1
    """

    for i in range(1, 255):
        yield f"{network}.{i}"


# ==============================
# DÉCOUVERTE RÉSEAU
# ==============================

def discover_network(network):
    """
    Découvre les machines actives.
    """

    active_hosts = []

    print(f"\n[+] Scan réseau : {network}.0/24\n")

    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:

        results = executor.map(scan_host, generate_ips(network))

        for result in results:
            if result:

                active_hosts.append(result)

                print(
                    f"[HOST UP] "
                    f"{result['ip']} "
                    f"({result['hostname']})"
                )

    return active_hosts