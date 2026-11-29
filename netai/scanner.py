"""Scan de ports TCP et banner grabbing."""

import re
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor

# Ports les plus intéressants sur un réseau domestique / petite entreprise.
COMMON_PORTS = [
    20, 21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 123, 135, 137, 139, 143,
    161, 389, 443, 445, 465, 514, 515, 548, 554, 587, 631, 636, 873, 993,
    995, 1080, 1194, 1433, 1521, 1723, 1883, 1900, 2049, 2375, 2376, 3000,
    3128, 3306, 3389, 3689, 4444, 5000, 5001, 5060, 5353, 5357, 5432, 5555,
    5900, 5901, 5985, 5986, 6379, 6667, 7000, 7547, 8000, 8008, 8009, 8080,
    8081, 8086, 8088, 8123, 8291, 8443, 8554, 8888, 9000, 9090, 9100, 9200,
    10000, 11211, 27017, 32400, 49152, 62078,
]

HTTP_PORTS = {80, 81, 3000, 5000, 7547, 8000, 8008, 8080, 8081, 8086, 8088,
              8123, 8888, 9000, 9090, 9200, 10000, 32400}
TLS_PORTS = {443, 5001, 8443, 9443}

# Ports d'impression brute : tout octet reçu part à l'impression, et certains
# modèles éjectent même une page vide à la simple connexion. On ne fait que
# constater qu'ils sont ouverts, sans jamais s'y connecter pour une bannière.
_RAW_PRINT = "Impression brute - non sondé (éviter une impression)"
NO_TOUCH_PORTS = {515: "LPD " + _RAW_PRINT,
                  **{p: "JetDirect " + _RAW_PRINT for p in range(9100, 9108)}}


def _port_open(ip, port, timeout):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def scan_ports(ip, ports=None, timeout=0.5, workers=300):
    """Renvoie la liste triée des ports TCP ouverts."""
    ports = ports or COMMON_PORTS
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = pool.map(lambda p: (p, _port_open(ip, p, timeout)), ports)
        return sorted(p for p, ok in results if ok)


def _clean(data):
    text = data.decode("utf-8", errors="replace")
    text = re.sub(r"[^\x20-\x7e\n]", "", text)
    return text.strip()[:300]


def _http_summary(raw):
    """Garde l'essentiel d'une réponse HTTP : statut, Server, titre."""
    lines = raw.splitlines()
    parts = [lines[0]] if lines else []
    for line in lines:
        if line.lower().startswith(("server:", "x-powered-by:", "www-authenticate:")):
            parts.append(line.strip())
    title = re.search(r"<title[^>]*>(.*?)</title>", raw, re.I | re.S)
    if title:
        parts.append("Title: " + title.group(1).strip()[:80])
    return " | ".join(parts)


def grab_banner(ip, port, timeout=2.0):
    """Tente d'identifier le service derrière un port ouvert."""
    if port in NO_TOUCH_PORTS:
        return NO_TOUCH_PORTS[port]
    try:
        if port in TLS_PORTS:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((ip, port), timeout=timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=ip) as s:
                    s.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                    data = s.recv(4096)
                    return "TLS " + s.version() + " | " + _http_summary(
                        data.decode("utf-8", errors="replace"))

        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if port in HTTP_PORTS:
                s.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                data = s.recv(4096)
                return _http_summary(data.decode("utf-8", errors="replace"))
            # Lecture PASSIVE uniquement : beaucoup de services (SSH, FTP, SMTP,
            # Telnet...) parlent en premier. On n'envoie JAMAIS de données à un
            # port inconnu : une imprimante (9100) imprimerait ce qu'on lui envoie.
            try:
                data = s.recv(1024)
            except socket.timeout:
                return None
            text = _clean(data)
            if text.startswith("HTTP/"):
                return _http_summary(data.decode("utf-8", errors="replace"))
            return text.splitlines()[0] if text else None
    except (OSError, ssl.SSLError):
        return None


def scan_host(ip, ports=None, banners=True):
    """Scan complet d'un hôte : ports ouverts + bannières."""
    open_ports = scan_ports(ip, ports)
    result = {}
    if banners and open_ports:
        with ThreadPoolExecutor(max_workers=16) as pool:
            for port, banner in zip(open_ports,
                                    pool.map(lambda p: grab_banner(ip, p), open_ports)):
                result[port] = banner
    else:
        result = {p: None for p in open_ports}
    return result
