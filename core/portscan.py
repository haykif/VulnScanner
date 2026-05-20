import socket
from concurrent.futures import ThreadPoolExecutor

from config import (
    SOCKET_TIMEOUT,
    MAX_THREADS,
    COMMON_PORTS
)


# ==============================
# BANNER GRABBING
# ==============================

def grab_banner(ip, port):
    """
    Récupère la bannière d'un service.
    """

    try:
        sock = socket.socket()
        sock.settimeout(SOCKET_TIMEOUT)

        sock.connect((ip, port))

        banner = sock.recv(1024)

        sock.close()

        return banner.decode(errors="ignore").strip()

    except:
        return None


# ==============================
# SCAN D'UN PORT
# ==============================

def scan_port(ip, port):
    """
    Vérifie si un port est ouvert.
    """

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

        sock.settimeout(SOCKET_TIMEOUT)

        result = sock.connect_ex((ip, port))

        if result == 0:

            service = COMMON_PORTS.get(port, "UNKNOWN")

            banner = grab_banner(ip, port)

            port_info = {
                "port": port,
                "service": service,
                "banner": banner
            }

            print(
                f"[OPEN] "
                f"{ip}:{port} "
                f"({service})"
            )

            if banner:
                print(f"        Banner: {banner}")

            sock.close()

            return port_info

        sock.close()

    except:
        pass

    return None


# ==============================
# SCAN COMPLET D'UN HOST
# ==============================

def scan_ports(ip, ports=None):
    """
    Scan plusieurs ports sur une machine.
    """

    if ports is None:
        ports = COMMON_PORTS.keys()

    open_ports = []

    print(f"\n[+] Scan des ports : {ip}\n")

    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:

        results = executor.map(
            lambda p: scan_port(ip, p),
            ports
        )

        for result in results:
            if result:
                open_ports.append(result)

    return open_ports