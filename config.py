# ==============================
# CONFIGURATION GLOBALE
# ==============================

# Timeout socket
SOCKET_TIMEOUT = 1

# Nombre maximum de threads
MAX_THREADS = 200

# Ports communs à scanner
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPC",
    135: "MSRPC",
    139: "NETBIOS",
    143: "IMAP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    587: "SMTP-SSL",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "ORACLE",
    3306: "MYSQL",
    3389: "RDP",
    5432: "POSTGRESQL",
    5900: "VNC",
    6379: "REDIS",
    8080: "HTTP-ALT",
    8443: "HTTPS-ALT"
}

# Headers HTTP de sécurité
SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy"
]

# Ports web
WEB_PORTS = [80, 443, 8080, 8443]

# Niveau de sévérité CVSS
CVSS_RATINGS = {
    (0.0, 3.9): "LOW",
    (4.0, 6.9): "MEDIUM",
    (7.0, 8.9): "HIGH",
    (9.0, 10.0): "CRITICAL"
}

# User-Agent HTTP
USER_AGENT = "CSL-Security-Scanner/1.0"

# Nom du dossier de rapports
REPORT_FOLDER = "reports"

# Extensions exportables
EXPORT_FORMATS = ["json", "html"]

# Active le mode debug
DEBUG = True