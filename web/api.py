from fastapi import FastAPI
from pydantic import BaseModel

from core.discovery import discover_network
from core.portscan import scan_ports
from core.http_analysis import analyze_http
from core.tls_analysis import analyze_tls
from core.os_detection import detect_os

from vulnerability.cpe_generator import (
    generate_cpes_from_fingerprint
)

from vulnerability.cve_matcher import (
    analyze_multiple_cpes
)

from core.fingerprint import (
    analyze_fingerprint
)

from core.reporting import (
    generate_reports
)


# ==============================
# FASTAPI
# ==============================

app = FastAPI(

    title="CSL Scanner API",

    description=(
        "Scanner de vulnérabilités "
        "défensif entreprise"
    ),

    version="1.0"
)


# ==============================
# MODÈLES
# ==============================

class NetworkRequest(BaseModel):

    network: str


class TargetRequest(BaseModel):

    target: str


# ==============================
# HOME
# ==============================

@app.get("/")

def home():

    return {

        "name": "CSL Scanner API",

        "status": "running"
    }


# ==============================
# DÉCOUVERTE RÉSEAU
# ==============================

@app.post("/discover")

def api_discover(
    request: NetworkRequest
):

    hosts = discover_network(
        request.network
    )

    return {

        "network": request.network,

        "hosts": hosts
    }


# ==============================
# SCAN PORTS
# ==============================

@app.post("/scan/ports")

def api_scan_ports(
    request: TargetRequest
):

    results = scan_ports(
        request.target
    )

    return {

        "target": request.target,

        "ports": results
    }


# ==============================
# ANALYSE HTTP
# ==============================

@app.post("/scan/http")

def api_scan_http(
    request: TargetRequest
):

    target = request.target

    if not target.startswith(
        "http"
    ):

        target = f"http://{target}"

    results = analyze_http(
        target
    )

    return results


# ==============================
# ANALYSE TLS
# ==============================

@app.post("/scan/tls")

def api_scan_tls(
    request: TargetRequest
):

    results = analyze_tls(
        request.target
    )

    return results


# ==============================
# DÉTECTION OS
# ==============================

@app.post("/scan/os")

def api_detect_os(
    request: TargetRequest
):

    results = detect_os(
        request.target
    )

    return results


# ==============================
# SCAN COMPLET
# ==============================

@app.post("/scan/full")

def api_full_scan(
    request: TargetRequest
):

    target = request.target

    # ======================
    # PORTSCAN
    # ======================

    ports = scan_ports(
        target
    )

    # ======================
    # FINGERPRINTS
    # ======================

    fingerprints = []

    banners = []

    for port in ports:

        if port.get("banner"):

            banners.append(
                port["banner"]
            )

        analysis = analyze_fingerprint(
            port
        )

        fingerprints.append(
            analysis
        )

    # ======================
    # OS DETECTION
    # ======================

    os_results = detect_os(
        target,
        banners
    )

    # ======================
    # CPE
    # ======================

    all_cpes = []

    for item in fingerprints:

        generated = (
            generate_cpes_from_fingerprint(
                item.get(
                    "fingerprints"
                )
            )
        )

        all_cpes.extend(
            generated
        )

    # ======================
    # CVE MATCHING
    # ======================

    vulnerabilities = (
        analyze_multiple_cpes(
            all_cpes
        )
    )

    # ======================
    # HTTP
    # ======================

    http_results = None

    for port in ports:

        if port["port"] in [
            80,
            8080
        ]:

            http_results = analyze_http(
                f"http://{target}"
            )

        if port["port"] in [
            443,
            8443
        ]:

            http_results = analyze_http(
                f"https://{target}"
            )

    # ======================
    # TLS
    # ======================

    tls_results = None

    for port in ports:

        if port["port"] in [
            443,
            8443
        ]:

            tls_results = analyze_tls(
                target
            )

    # ======================
    # RAPPORT FINAL
    # ======================

    final_results = {

        "target": target,

        "ports": ports,

        "fingerprints": fingerprints,

        "os_detection": os_results,

        "cpes": all_cpes,

        "vulnerabilities": vulnerabilities,

        "http_analysis": http_results,

        "tls_analysis": tls_results
    }

    # ======================
    # EXPORT RAPPORTS
    # ======================

    reports = generate_reports(

        target,

        final_results
    )

    final_results["reports"] = reports

    return final_results