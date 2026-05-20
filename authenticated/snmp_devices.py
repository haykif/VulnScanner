from pysnmp.hlapi import *


# ==============================
# REQUÊTE SNMP SIMPLE
# ==============================

def snmp_get(
    target,
    oid,
    community="public",
    port=161
):
    """
    Requête SNMP GET.
    """

    try:

        iterator = getCmd(

            SnmpEngine(),

            CommunityData(
                community,
                mpModel=1
            ),

            UdpTransportTarget(
                (target, port),
                timeout=2,
                retries=1
            ),

            ContextData(),

            ObjectType(
                ObjectIdentity(oid)
            )
        )

        error_indication, \
        error_status, \
        error_index, \
        var_binds = next(iterator)

        if error_indication:
            return None

        if error_status:
            return None

        for var_bind in var_binds:

            return str(var_bind[1])

    except Exception as e:

        print(
            f"[SNMP ERROR] {e}"
        )

    return None


# ==============================
# WALK SNMP
# ==============================

def snmp_walk(
    target,
    oid,
    community="public",
    port=161
):
    """
    SNMP WALK.
    """

    results = []

    try:

        for (
            error_indication,
            error_status,
            error_index,
            var_binds
        ) in nextCmd(

            SnmpEngine(),

            CommunityData(
                community,
                mpModel=1
            ),

            UdpTransportTarget(
                (target, port),
                timeout=2,
                retries=1
            ),

            ContextData(),

            ObjectType(
                ObjectIdentity(oid)
            ),

            lexicographicMode=False
        ):

            if error_indication:
                break

            if error_status:
                break

            for var_bind in var_binds:

                results.append({
                    "oid": str(var_bind[0]),
                    "value": str(var_bind[1])
                })

    except Exception as e:

        print(
            f"[SNMP WALK ERROR] {e}"
        )

    return results


# ==============================
# INFOS SYSTÈME
# ==============================

def get_system_info(
    target,
    community="public"
):
    """
    Informations système SNMP.
    """

    system_info = {

        "hostname": None,

        "description": None,

        "uptime": None,

        "contact": None,

        "location": None
    }

    # sysName
    system_info["hostname"] = snmp_get(

        target,

        "1.3.6.1.2.1.1.5.0",

        community
    )

    # sysDescr
    system_info["description"] = snmp_get(

        target,

        "1.3.6.1.2.1.1.1.0",

        community
    )

    # sysUpTime
    system_info["uptime"] = snmp_get(

        target,

        "1.3.6.1.2.1.1.3.0",

        community
    )

    # sysContact
    system_info["contact"] = snmp_get(

        target,

        "1.3.6.1.2.1.1.4.0",

        community
    )

    # sysLocation
    system_info["location"] = snmp_get(

        target,

        "1.3.6.1.2.1.1.6.0",

        community
    )

    return system_info


# ==============================
# INTERFACES RÉSEAU
# ==============================

def get_network_interfaces(
    target,
    community="public"
):
    """
    Interfaces réseau.
    """

    interfaces = snmp_walk(

        target,

        "1.3.6.1.2.1.2.2.1.2",

        community
    )

    return interfaces


# ==============================
# ADRESSES MAC
# ==============================

def get_mac_addresses(
    target,
    community="public"
):
    """
    Adresses MAC.
    """

    macs = snmp_walk(

        target,

        "1.3.6.1.2.1.2.2.1.6",

        community
    )

    return macs


# ==============================
# INVENTAIRE COMPLET
# ==============================

def collect_snmp_inventory(
    target,
    community="public"
):
    """
    Inventaire SNMP complet.
    """

    results = {

        "target": target,

        "system_info": None,

        "interfaces": None,

        "mac_addresses": None
    }

    # ======================
    # SYSTEM INFO
    # ======================

    results["system_info"] = (
        get_system_info(
            target,
            community
        )
    )

    # ======================
    # INTERFACES
    # ======================

    results["interfaces"] = (
        get_network_interfaces(
            target,
            community
        )
    )

    # ======================
    # MAC ADDRESSES
    # ======================

    results["mac_addresses"] = (
        get_mac_addresses(
            target,
            community
        )
    )

    return results


# ==============================
# AFFICHAGE
# ==============================

def print_snmp_inventory(
    inventory
):

    print(
        "\n========== SNMP INVENTORY ==========\n"
    )

    print(
        f"Target : "
        f"{inventory['target']}"
    )

    system_info = inventory.get(
        "system_info",
        {}
    )

    print(
        f"\nHostname : "
        f"{system_info.get('hostname')}"
    )

    print(
        f"Description : "
        f"{system_info.get('description')}"
    )

    print(
        f"Uptime : "
        f"{system_info.get('uptime')}"
    )

    print(
        f"Location : "
        f"{system_info.get('location')}"
    )

    interfaces = inventory.get(
        "interfaces",
        []
    )

    print(
        f"\nInterfaces détectées : "
        f"{len(interfaces)}"
    )

    macs = inventory.get(
        "mac_addresses",
        []
    )

    print(
        f"Adresses MAC détectées : "
        f"{len(macs)}"
    )