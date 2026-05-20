from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from core.reporting import (
    generate_reports
)

from core.portscan import scan_ports

from core.http_analysis import (
    analyze_http
)

from core.tls_analysis import (
    analyze_tls
)

from core.os_detection import (
    detect_os
)

from core.fingerprint import (
    analyze_fingerprint
)

from vulnerability.cpe_generator import (
    generate_cpes_from_fingerprint
)

from vulnerability.cve_matcher import (
    analyze_multiple_cpes
)

from core.risk_engine import (
    analyze_vulnerability_risk
)


# ==============================
# FASTAPI
# ==============================

app = FastAPI()


# ==============================
# STATIC FILES
# ==============================

app.mount(
    "/static",
    StaticFiles(directory="web/static"),
    name="static"
)


# ==============================
# TEMPLATES
# ==============================

templates = Jinja2Templates(
    directory="web/templates"
)


# ==============================
# DASHBOARD
# ==============================

@app.get(
    "/",
    response_class=HTMLResponse
)

async def dashboard(
    request: Request
):

    return templates.TemplateResponse(

        "dashboard.html",

        {
            "request": request,
            "results": None
        }
    )


# ==============================
# FULL SCAN
# ==============================

@app.get(
    "/scan/{target}",
    response_class=HTMLResponse
)

async def scan_target(
    request: Request,
    target: str
):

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
    # CVE
    # ======================

    cve_results = (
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
    # RISK ENGINE
    # ======================

    vulnerabilities = []

    for result in cve_results:

        for vuln in result.get(
            "exact_matches",
            []
        ):

            analyzed = (
                analyze_vulnerability_risk(
                    vuln
                )
            )

            vulnerabilities.append(
                analyzed
            )

    # ======================
    # FINAL REPORT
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
    # EXPORT REPORTS
    # ======================

    reports = generate_reports(

        target,

        final_results
    )

    final_results["reports"] = reports

    return templates.TemplateResponse(

        "dashboard.html",

        {
            "request": request,
            "results": final_results
        }
    )