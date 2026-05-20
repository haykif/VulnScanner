import socket
import ssl
import json
import threading
import requests
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from colorama import Fore, init

init(autoreset=True)

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    139: "NETBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MYSQL",
    3389: "RDP",
    5432: "POSTGRESQL",
    8080: "HTTP-ALT"
}

TIMEOUT = 1
REPORT = {
    "target": "",
    "scan_date": "",
    "open_ports": [],
    "http_analysis": {},
    "tls_analysis": {}
}

lock = threading.Lock()


def banner_grab(ip, port):
    try:
        sock = socket.socket()
        sock.settimeout(TIMEOUT)
        sock.connect((ip, port))
        banner = sock.recv(1024).decode(errors="ignore").strip()
        sock.close()
        return banner
    except:
        return ""


def scan_port(ip, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(TIMEOUT)
        result = sock.connect_ex((ip, port))

        if result == 0:
            service = COMMON_PORTS.get(port, "UNKNOWN")
            banner = banner_grab(ip, port)

            data = {
                "port": port,
                "service": service,
                "banner": banner
            }

            with lock:
                REPORT["open_ports"].append(data)

            print(Fore.GREEN + f"[OPEN] {port}/tcp ({service})")

            if banner:
                print(Fore.CYAN + f"       Banner: {banner}")

        sock.close()

    except Exception as e:
        print(Fore.RED + f"Erreur sur le port {port}: {e}")



def analyze_http(url):
    try:
        response = requests.get(url, timeout=5, verify=False)

        headers = response.headers

        security_headers = {
            "Content-Security-Policy": headers.get("Content-Security-Policy"),
            "Strict-Transport-Security": headers.get("Strict-Transport-Security"),
            "X-Frame-Options": headers.get("X-Frame-Options"),
            "X-Content-Type-Options": headers.get("X-Content-Type-Options"),
            "Referrer-Policy": headers.get("Referrer-Policy")
        }

        missing = [
            k for k, v in security_headers.items() if v is None
        ]

        REPORT["http_analysis"] = {
            "url": url,
            "server": headers.get("Server"),
            "security_headers": security_headers,
            "missing_headers": missing,
            "status_code": response.status_code
        }

        print(Fore.YELLOW + "\n[HTTP ANALYSIS]")
        print(f"Server: {headers.get('Server')}")

        if missing:
            print(Fore.RED + "Headers manquants:")
            for h in missing:
                print(f" - {h}")
        else:
            print(Fore.GREEN + "Tous les headers de sécurité sont présents.")

    except Exception as e:
        print(Fore.RED + f"Analyse HTTP impossible: {e}")



def analyze_tls(host, port=443):
    try:
        context = ssl.create_default_context()

        with socket.create_connection((host, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()

                REPORT["tls_analysis"] = {
                    "tls_version": version,
                    "cipher": cipher,
                    "certificate_subject": cert.get("subject"),
                    "certificate_issuer": cert.get("issuer")
                }

                print(Fore.MAGENTA + "\n[TLS ANALYSIS]")
                print(f"TLS Version : {version}")
                print(f"Cipher      : {cipher[0]}")

                if "TLSv1" in version and version != "TLSv1.3":
                    print(Fore.RED + "Version TLS ancienne détectée.")

    except Exception as e:
        print(Fore.RED + f"Analyse TLS impossible: {e}")



def save_report(target):
    REPORT["target"] = target
    REPORT["scan_date"] = str(datetime.now())

    filename = f"report_{target.replace('.', '_')}.json"

    with open(filename, "w", encoding="utf-8") as f:
        json.dump(REPORT, f, indent=4)

    print(Fore.GREEN + f"\nRapport sauvegardé: {filename}")



def resolve_target(target):
    try:
        return socket.gethostbyname(target)
    except:
        print(Fore.RED + "Impossible de résoudre la cible.")
        exit()



def main():
    print(Fore.BLUE + "=== Scanner de vulnérabilités défensif ===\n")

    target = input("Cible (IP ou domaine) : ").strip()
    ip = resolve_target(target)

    print(Fore.YELLOW + f"\nIP résolue : {ip}")
    print(Fore.YELLOW + "Début du scan...\n")

    ports = list(COMMON_PORTS.keys())

    with ThreadPoolExecutor(max_workers=100) as executor:
        executor.map(lambda p: scan_port(ip, p), ports)

    if any(p["port"] == 80 for p in REPORT["open_ports"]):
        analyze_http(f"http://{target}")

    if any(p["port"] == 443 for p in REPORT["open_ports"]):
        analyze_http(f"https://{target}")
        analyze_tls(target)

    save_report(target)


if __name__ == "__main__":
    requests.packages.urllib3.disable_warnings()
    main()