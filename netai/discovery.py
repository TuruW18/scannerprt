"""Découverte des machines du réseau local (ping + sondes TCP + table ARP)."""

import platform
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor

IS_WINDOWS = platform.system() == "Windows"

# Ports très souvent ouverts : si l'un répond (même "connexion refusée"),
# la machine est vivante, même si elle bloque le ping.
PROBE_PORTS = [80, 443, 22, 445, 139, 135, 53, 62078, 8080, 554]

MAC_RE = re.compile(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}")
IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")

# Petite base de préfixes MAC (OUI) dont on est sûrs.
OUI = {
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "D8:3A:DD": "Raspberry Pi",
    "00:11:32": "Synology",
    "00:50:56": "VMware",
    "00:0C:29": "VMware",
    "08:00:27": "VirtualBox",
    "52:54:00": "QEMU/KVM",
    "00:15:5D": "Hyper-V",
}


def _ping(ip, timeout_ms=600):
    if IS_WINDOWS:
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
        flags = 0x08000000  # CREATE_NO_WINDOW
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]
        flags = 0
    try:
        out = subprocess.run(cmd, capture_output=True, text=True,
                             timeout=3, creationflags=flags)
    except (OSError, subprocess.TimeoutExpired):
        return False
    # Sous Windows, "Impossible de joindre l'hôte" renvoie parfois code 0 :
    # on vérifie la présence d'un TTL dans la réponse.
    return out.returncode == 0 and "ttl" in out.stdout.lower()


def _tcp_alive(ip, timeout=0.4):
    for port in PROBE_PORTS:
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return True
        except ConnectionRefusedError:
            return True  # la machine a répondu "fermé" : elle existe
        except OSError:
            continue
    return False


def _alive(ip):
    return _ping(ip) or _tcp_alive(ip)


def read_arp_table():
    """Renvoie {ip: mac} depuis la table ARP du système."""
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True,
                             timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        try:  # Linux récent sans "arp"
            out = subprocess.run(["ip", "neigh"], capture_output=True,
                                 text=True, timeout=5).stdout
        except (OSError, subprocess.TimeoutExpired):
            return {}
    table = {}
    for line in out.splitlines():
        ip_m, mac_m = IP_RE.search(line), MAC_RE.search(line)
        if ip_m and mac_m:
            mac = mac_m.group(0).replace("-", ":").upper()
            if mac not in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
                table[ip_m.group(1)] = mac
    return table


def mac_vendor(mac):
    if not mac:
        return None
    if int(mac[1], 16) & 0x2:
        # Bit "administré localement" : MAC aléatoire (iPhone/Android récents)
        return "MAC aléatoire (smartphone/PC récent probable)"
    return OUI.get(mac[:8])


def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return None


def discover(subnet, workers=128, progress=None):
    """Trouve les machines actives du sous-réseau. Renvoie une liste de dicts."""
    ips = [str(ip) for ip in subnet.hosts()]
    alive = set()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for i, (ip, ok) in enumerate(zip(ips, pool.map(_alive, ips)), 1):
            if ok:
                alive.add(ip)
            if progress:
                progress(i, len(ips))

    # Les machines qui bloquent ping + TCP répondent quand même à l'ARP :
    # après le balayage, elles apparaissent dans la table ARP.
    arp = read_arp_table()
    for ip in arp:
        if ip in ips:
            alive.add(ip)

    with ThreadPoolExecutor(max_workers=32) as pool:
        names = dict(zip(alive, pool.map(reverse_dns, alive)))

    hosts = []
    for ip in sorted(alive, key=lambda x: tuple(map(int, x.split(".")))):
        mac = arp.get(ip)
        hosts.append({
            "ip": ip,
            "hostname": names.get(ip),
            "mac": mac,
            "vendor": mac_vendor(mac),
        })
    return hosts
