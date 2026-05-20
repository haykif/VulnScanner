from config import CVSS_RATINGS


# ==============================
# NIVEAU CVSS
# ==============================

def get_cvss_rating(score):
    """
    Retourne le niveau de criticité
    selon le score CVSS.
    """

    for score_range, rating in CVSS_RATINGS.items():

        minimum, maximum = score_range

        if minimum <= score <= maximum:
            return rating

    return "UNKNOWN"


# ==============================
# CRITICITÉ ACTIF
# ==============================

def calculate_asset_criticality(
    asset_type
):
    """
    Pondération métier.
    """

    critical_assets = {

        "firewall": 2.0,
        "domain_controller": 2.0,
        "server": 1.5,
        "database": 1.8,
        "workstation": 1.0,
        "iot": 1.2,
        "printer": 0.6,
        "test_machine": 0.4
    }

    return critical_assets.get(
        asset_type,
        1.0
    )


# ==============================
# SCORE FINAL
# ==============================

def calculate_risk_score(
    cvss_score,
    asset_type="server"
):
    """
    Calcul du score contextualisé.
    """

    multiplier = calculate_asset_criticality(
        asset_type
    )

    final_score = round(
        cvss_score * multiplier,
        1
    )

    if final_score > 10:
        final_score = 10.0

    return final_score


# ==============================
# ANALYSE COMPLÈTE
# ==============================

def analyze_vulnerability_risk(
    vulnerability,
    asset_type="server"
):
    """
    Analyse complète d'une vulnérabilité.
    """

    base_cvss = vulnerability.get(
        "cvss",
        0.0
    )

    final_score = calculate_risk_score(
        base_cvss,
        asset_type
    )

    severity = get_cvss_rating(
        final_score
    )

    risk = {
        "cve": vulnerability.get("cve"),
        "description": vulnerability.get(
            "description"
        ),
        "base_cvss": base_cvss,
        "final_score": final_score,
        "severity": severity,
        "asset_type": asset_type,
        "fix": vulnerability.get("fix")
    }

    return risk


# ==============================
# TRI DES VULNÉRABILITÉS
# ==============================

def sort_vulnerabilities(
    vulnerabilities
):
    """
    Trie par criticité décroissante.
    """

    return sorted(

        vulnerabilities,

        key=lambda x: x.get(
            "final_score",
            0
        ),

        reverse=True
    )


# ==============================
# STATISTIQUES
# ==============================

def generate_risk_statistics(
    vulnerabilities
):
    """
    Génère les statistiques globales.
    """

    stats = {

        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0
    }

    for vuln in vulnerabilities:

        severity = vuln.get(
            "severity"
        )

        if severity in stats:
            stats[severity] += 1

    return stats


# ==============================
# AFFICHAGE
# ==============================

def print_risk_analysis(
    vulnerabilities
):

    print(
        "\n========== RISK ANALYSIS ==========\n"
    )

    for vuln in vulnerabilities:

        print(
            f"[{vuln['severity']}] "
            f"{vuln['cve']}"
        )

        print(
            f"  Score : "
            f"{vuln['final_score']}"
        )

        print(
            f"  Description : "
            f"{vuln['description']}"
        )

        print(
            f"  Correctif : "
            f"{vuln['fix']}"
        )

        print()

    stats = generate_risk_statistics(
        vulnerabilities
    )

    print(
        "\n========== STATISTIQUES ==========\n"
    )

    for severity, count in stats.items():

        print(
            f"{severity} : {count}"
        )