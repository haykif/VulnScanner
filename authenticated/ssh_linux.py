import paramiko


# ==============================
# CONNEXION SSH
# ==============================

def create_ssh_connection(
    host,
    username,
    password,
    port=22
):
    """
    Établit une connexion SSH.
    """

    try:

        ssh = paramiko.SSHClient()

        ssh.set_missing_host_key_policy(
            paramiko.AutoAddPolicy()
        )

        ssh.connect(

            hostname=host,

            port=port,

            username=username,

            password=password,

            timeout=5
        )

        return ssh

    except Exception as e:

        print(
            f"[SSH ERROR] "
            f"{host} : {e}"
        )

        return None


# ==============================
# EXÉCUTION COMMANDE
# ==============================

def execute_command(
    ssh,
    command
):
    """
    Exécute une commande distante.
    """

    try:

        stdin, stdout, stderr = ssh.exec_command(
            command
        )

        output = stdout.read().decode(
            errors="ignore"
        )

        return output.strip()

    except Exception as e:

        print(
            f"[COMMAND ERROR] {e}"
        )

        return None


# ==============================
# RÉCUPÉRATION KERNEL
# ==============================

def get_kernel_version(
    ssh
):
    """
    Version kernel Linux.
    """

    return execute_command(
        ssh,
        "uname -a"
    )


# ==============================
# PACKAGES DEBIAN/UBUNTU
# ==============================

def get_dpkg_packages(
    ssh
):
    """
    Liste paquets Debian/Ubuntu.
    """

    output = execute_command(
        ssh,
        "dpkg -l"
    )

    return output


# ==============================
# PACKAGES RHEL/CENTOS
# ==============================

def get_rpm_packages(
    ssh
):
    """
    Liste paquets RPM.
    """

    output = execute_command(
        ssh,
        "rpm -qa"
    )

    return output


# ==============================
# SERVICES ACTIFS
# ==============================

def get_running_services(
    ssh
):
    """
    Services systemd actifs.
    """

    output = execute_command(

        ssh,

        "systemctl list-units "
        "--type=service "
        "--state=running"
    )

    return output


# ==============================
# UTILISATEURS
# ==============================

def get_logged_users(
    ssh
):
    """
    Utilisateurs connectés.
    """

    return execute_command(
        ssh,
        "who"
    )


# ==============================
# INVENTAIRE COMPLET
# ==============================

def collect_linux_inventory(
    host,
    username,
    password
):
    """
    Inventaire Linux complet.
    """

    results = {

        "host": host,

        "kernel": None,

        "packages": None,

        "services": None,

        "users": None,

        "distribution": None
    }

    ssh = create_ssh_connection(
        host,
        username,
        password
    )

    if not ssh:
        return results

    # ======================
    # KERNEL
    # ======================

    kernel = get_kernel_version(
        ssh
    )

    results["kernel"] = kernel

    # ======================
    # DISTRO
    # ======================

    distro = execute_command(

        ssh,

        "cat /etc/os-release"
    )

    results["distribution"] = distro

    # ======================
    # PACKAGES
    # ======================

    dpkg_test = execute_command(
        ssh,
        "which dpkg"
    )

    rpm_test = execute_command(
        ssh,
        "which rpm"
    )

    if dpkg_test:

        results["packages"] = (
            get_dpkg_packages(ssh)
        )

    elif rpm_test:

        results["packages"] = (
            get_rpm_packages(ssh)
        )

    # ======================
    # SERVICES
    # ======================

    results["services"] = (
        get_running_services(ssh)
    )

    # ======================
    # USERS
    # ======================

    results["users"] = (
        get_logged_users(ssh)
    )

    ssh.close()

    return results


# ==============================
# AFFICHAGE
# ==============================

def print_linux_inventory(
    inventory
):

    print(
        "\n========== LINUX INVENTORY ==========\n"
    )

    print(
        f"Host : "
        f"{inventory['host']}"
    )

    print(
        f"\nKernel :\n"
        f"{inventory['kernel']}"
    )

    print(
        f"\nDistribution :\n"
        f"{inventory['distribution']}"
    )

    print(
        f"\nRunning Services :\n"
        f"{inventory['services']}"
    )

    print(
        f"\nLogged Users :\n"
        f"{inventory['users']}"
    )

    packages = inventory.get(
        "packages"
    )

    if packages:

        print(
            "\nPackages détectés : "
            "OK"
        )

        print(
            f"Nombre de caractères : "
            f"{len(packages)}"
        )