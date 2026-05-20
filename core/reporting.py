import os
import json
from datetime import datetime

from config import REPORT_FOLDER


# ==============================
# CRÉATION DOSSIER RAPPORTS
# ==============================

def ensure_report_folder():

    if not os.path.exists(REPORT_FOLDER):
        os.makedirs(REPORT_FOLDER)


# ==============================
# NOM DE FICHIER
# ==============================

def generate_report_filename(
    target,
    extension
):

    timestamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S"
    )

    safe_target = target.replace(
        ".",
        "_"
    )

    filename = (
        f"{safe_target}_{timestamp}.{extension}"
    )

    return os.path.join(
        REPORT_FOLDER,
        filename
    )


# ==============================
# EXPORT JSON
# ==============================

def export_json(
    target,
    data
):

    ensure_report_folder()

    filename = generate_report_filename(
        target,
        "json"
    )

    with open(
        filename,
        "w",
        encoding="utf-8"
    ) as f:

        json.dump(
            data,
            f,
            indent=4,
            ensure_ascii=False
        )

    print(
        f"\n[+] Rapport JSON sauvegardé : "
        f"{filename}"
    )

    return filename


# ==============================
# EXPORT HTML
# ==============================

def export_html(
    target,
    data
):

    ensure_report_folder()

    filename = generate_report_filename(
        target,
        "html"
    )

    html = f"""
    <html>
    <head>
        <title>Scan Report - {target}</title>

        <style>

            body {{
                background-color: #111;
                color: #eee;
                font-family: Arial;
                margin: 40px;
            }}

            h1 {{
                color: #00ff88;
            }}

            h2 {{
                color: #4da6ff;
            }}

            .critical {{
                color: red;
            }}

            .high {{
                color: orange;
            }}

            .medium {{
                color: yellow;
            }}

            .low {{
                color: lightgreen;
            }}

            pre {{
                background: #1e1e1e;
                padding: 15px;
                border-radius: 10px;
                overflow-x: auto;
            }}

            .section {{
                margin-bottom: 40px;
            }}

        </style>

    </head>

    <body>

        <h1>
            Rapport de Scan
        </h1>

        <div class="section">

            <h2>Informations</h2>

            <p>
                <strong>Cible :</strong>
                {target}
            </p>

            <p>
                <strong>Date :</strong>
                {datetime.now()}
            </p>

        </div>

        <div class="section">

            <h2>Résultats</h2>

            <pre>
{json.dumps(data, indent=4, ensure_ascii=False)}
            </pre>

        </div>

    </body>

    </html>
    """

    with open(
        filename,
        "w",
        encoding="utf-8"
    ) as f:

        f.write(html)

    print(
        f"\n[+] Rapport HTML sauvegardé : "
        f"{filename}"
    )

    return filename


# ==============================
# RAPPORT COMPLET
# ==============================

def generate_reports(
    target,
    data
):

    files = {}

    json_file = export_json(
        target,
        data
    )

    html_file = export_html(
        target,
        data
    )

    files["json"] = json_file
    files["html"] = html_file

    return files