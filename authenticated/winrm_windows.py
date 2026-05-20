import winrm


# ==============================
# CONNEXION WINRM
# ==============================

def create_winrm_session(
    host,
    username,
    password
):
    """
    Création session WinRM.
    """

    try:

        session = winrm.Session(

            target=host,

            auth=(
                username,
                password
            )
        )

        return session

    except Exception as e:

        print(
            f"[WINRM ERROR] "
            f"{host} : {e}"
        )

        return None


# ==============================
# EXÉCUTION POWERSHELL
# ==============================

def execute_powershell(
    session,
    command
):
    """
    Exécute une commande PowerShell.
    """

    try:

        result = session.run_ps(
            command
        )

        output = result.std_out.decode(
            errors="ignore"
        )

        return output.strip()

    except Exception as e:

        print(
            f"[POWERSHELL ERROR] "
            f"{e}"
        )

        return None


# ==============================
# INFOS SYSTÈME
# ==============================

def get_system_info(
    session
):
    """
    Informations système Windows.
    """

    command = """
    Get-ComputerInfo |
    Select-Object `
        CsName,
        WindowsProductName,
        WindowsVersion,
        OsArchitecture
    """

    return execute_powershell(
        session,
        command
    )


# ==============================
# HOTFIX / KB
# ==============================

def get_installed_hotfixes(
    session
):
    """
    Correctifs installés.
    """

    command = """
    Get-HotFix |
    Select-Object `
        HotFixID,
        InstalledOn
    """

    return execute_powershell(
        session,
        command
    )


# ==============================
# LOGICIELS INSTALLÉS
# ==============================

def get_installed_software(
    session
):
    """
    Logiciels installés.
    """

    command = r"""
    Get-ItemProperty `
    HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* |

    Select-Object `
        DisplayName,
        DisplayVersion
    """

    return execute_powershell(
        session,
        command
    )


# ==============================
# SERVICES ACTIFS
# ==============================

def get_running_services(
    session
):
    """
    Services Windows actifs.
    """

    command = """
    Get-Service |

    Where-Object {
        $_.Status -eq 'Running'
    } |

    Select-Object `
        Name,
        DisplayName
    """

    return execute_powershell(
        session,
        command
    )


# ==============================
# UTILISATEURS LOCAUX
# ==============================

def get_local_users(
    session
):
    """
    Comptes locaux.
    """

    command = """
    Get-LocalUser |

    Select-Object `
        Name,
        Enabled
    """

    return execute_powershell(
        session,
        command
    )


# ==============================
# ANTIVIRUS
# ==============================

def get_antivirus_info(
    session
):
    """
    Antivirus Windows Defender.
    """

    command = """
    Get-MpComputerStatus |

    Select-Object `
        AMServiceEnabled,
        AntivirusEnabled,
        RealTimeProtectionEnabled
    """

    return execute_powershell(
        session,
        command
    )


# ==============================
# INVENTAIRE COMPLET
# ==============================

def collect_windows_inventory(
    host,
    username,
    password
):
    """
    Inventaire Windows complet.
    """

    results = {

        "host": host,

        "system_info": None,

        "hotfixes": None,

        "software": None,

        "services": None,

        "users": None,

        "antivirus": None
    }

    session = create_winrm_session(

        host,
        username,
        password
    )

    if not session:
        return results

    # ======================
    # SYSTÈME
    # ======================

    results["system_info"] = (
        get_system_info(session)
    )

    # ======================
    # HOTFIX
    # ======================

    results["hotfixes"] = (
        get_installed_hotfixes(session)
    )

    # ======================
    # SOFTWARE
    # ======================

    results["software"] = (
        get_installed_software(session)
    )

    # ======================
    # SERVICES
    # ======================

    results["services"] = (
        get_running_services(session)
    )

    # ======================
    # USERS
    # ======================

    results["users"] = (
        get_local_users(session)
    )

    # ======================
    # ANTIVIRUS
    # ======================

    results["antivirus"] = (
        get_antivirus_info(session)
    )

    return results


# ==============================
# AFFICHAGE
# ==============================

def print_windows_inventory(
    inventory
):

    print(
        "\n========== WINDOWS INVENTORY ==========\n"
    )

    print(
        f"Host : "
        f"{inventory['host']}"
    )

    print(
        f"\nSystem Info :\n"
        f"{inventory['system_info']}"
    )

    print(
        f"\nInstalled Hotfixes :\n"
        f"{inventory['hotfixes']}"
    )

    print(
        f"\nInstalled Software :\n"
        f"{inventory['software']}"
    )

    print(
        f"\nRunning Services :\n"
        f"{inventory['services']}"
    )

    print(
        f"\nLocal Users :\n"
        f"{inventory['users']}"
    )

    print(
        f"\nAntivirus :\n"
        f"{inventory['antivirus']}"
    )