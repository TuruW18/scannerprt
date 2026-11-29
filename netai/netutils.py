"""Outils réseau de base : détection du sous-réseau local et garde-fous."""

import ipaddress
import socket

# On refuse de scanner plus gros qu'un /20 (4094 hôtes) pour éviter les abus
# et les scans qui durent des heures.
MAX_PREFIX = 20


def local_ip():
    """IP locale de la machine sur l'interface qui sort vers Internet.

    Aucun paquet n'est envoyé : connect() sur un socket UDP choisit juste
    l'interface de sortie.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def guess_subnet():
    """Devine le réseau local (on suppose un /24, cas de 99 % des box)."""
    ip = local_ip()
    return ipaddress.ip_network(f"{ip}/24", strict=False)


def validate_subnet(text):
    """Vérifie que le réseau demandé est privé et de taille raisonnable."""
    net = ipaddress.ip_network(text, strict=False)
    if net.version != 4:
        raise ValueError("Seul l'IPv4 est supporté.")
    if not net.is_private:
        raise ValueError(
            f"{net} n'est pas un réseau privé. Cet outil ne scanne que "
            "ton réseau local (192.168.x.x, 10.x.x.x, 172.16-31.x.x)."
        )
    if net.prefixlen < MAX_PREFIX:
        raise ValueError(f"{net} est trop grand (maximum /{MAX_PREFIX}).")
    return net


def ip_allowed(ip, subnet):
    """Garde-fou pour l'agent IA : il ne peut toucher qu'aux IP du réseau scanné."""
    try:
        return ipaddress.ip_address(ip) in subnet
    except ValueError:
        return False


def default_gateway():
    """IP de la box/routeur (passerelle par défaut), ou None."""
    import platform
    import re
    import subprocess
    try:
        if platform.system() == "Windows":
            out = subprocess.run(["route", "print", "0.0.0.0"], capture_output=True,
                                 text=True, timeout=5).stdout
            m = re.search(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", out, re.M)
        else:
            out = subprocess.run(["ip", "route"], capture_output=True,
                                 text=True, timeout=5).stdout
            m = re.search(r"^default via (\d+\.\d+\.\d+\.\d+)", out, re.M)
        return m.group(1) if m else None
    except (OSError, subprocess.TimeoutExpired):
        return None
