"""Moteur de règles : transforme ports + bannières en constats de sécurité.

C'est lui qui fait le gros de l'analyse, sans IA et sans coût. Le LLM local
ne sert qu'à creuser et à rédiger.
"""

import re

SEVERITY_ORDER = {"critique": 4, "élevé": 3, "moyen": 2, "faible": 1, "info": 0}

# port -> (service, gravité, explication)
PORT_RULES = {
    21: ("FTP", "élevé", "FTP transmet identifiants et fichiers en clair."),
    23: ("Telnet", "critique", "Telnet transmet tout en clair, mot de passe compris. Très ciblé par les botnets (Mirai)."),
    25: ("SMTP", "faible", "Serveur mail : vérifier qu'il n'est pas un relais ouvert."),
    135: ("MS-RPC", "faible", "RPC Windows : normal sur un PC Windows, ne doit pas être exposé hors du LAN."),
    139: ("NetBIOS", "moyen", "NetBIOS/SMB ancien : vecteur classique de propagation de malware."),
    161: ("SNMP", "moyen", "SNMP avec la communauté par défaut 'public' divulgue la configuration."),
    445: ("SMB", "moyen", "Partage de fichiers Windows : vérifier que SMBv1 est désactivé et les partages protégés."),
    554: ("RTSP", "moyen", "Flux vidéo (caméra) : souvent accessible sans mot de passe."),
    1433: ("MSSQL", "élevé", "Base de données SQL Server joignable directement."),
    1883: ("MQTT", "moyen", "Broker IoT MQTT : souvent sans authentification."),
    2375: ("Docker API", "critique", "API Docker sans TLS : prise de contrôle totale de la machine possible."),
    3306: ("MySQL", "élevé", "Base de données MySQL joignable directement."),
    3389: ("RDP", "moyen", "Bureau à distance Windows : cible n°1 du brute-force, à ne jamais exposer sur Internet."),
    4444: ("?", "élevé", "Port classique des reverse shells (Metasploit) : à vérifier."),
    5432: ("PostgreSQL", "élevé", "Base de données PostgreSQL joignable directement."),
    5555: ("ADB", "critique", "Android Debug Bridge ouvert : contrôle total de l'appareil Android/TV."),
    5900: ("VNC", "élevé", "Prise en main à distance VNC : souvent mal protégée."),
    5901: ("VNC", "élevé", "Prise en main à distance VNC : souvent mal protégée."),
    5985: ("WinRM", "moyen", "Administration à distance Windows (HTTP)."),
    6379: ("Redis", "critique", "Redis est souvent sans mot de passe : exécution de code possible."),
    6667: ("IRC", "élevé", "IRC : utilisé par certains botnets comme canal de contrôle."),
    7547: ("TR-069", "moyen", "Gestion à distance de la box par l'opérateur (CWMP)."),
    8291: ("Winbox", "moyen", "Administration MikroTik : plusieurs failles critiques connues."),
    9200: ("Elasticsearch", "élevé", "Elasticsearch sans authentification expose toutes ses données."),
    11211: ("Memcached", "élevé", "Memcached sans authentification."),
    27017: ("MongoDB", "critique", "MongoDB souvent sans authentification : fuite de données."),
}

INFO_PORTS = {
    22: "SSH", 53: "DNS", 80: "HTTP", 443: "HTTPS", 631: "IPP (imprimante)",
    548: "AFP", 3000: "HTTP-alt", 5000: "HTTP-alt/UPnP", 5001: "HTTPS-alt",
    5353: "mDNS", 8000: "HTTP-alt", 8008: "HTTP (Chromecast)", 8009: "Cast",
    8080: "HTTP-proxy", 8443: "HTTPS-alt", 8123: "Home Assistant",
    32400: "Plex", 62078: "iPhone/iPad sync",
}

# Versions vulnérables connues : (regex sur la bannière, gravité, message)
VERSION_RULES = [
    (r"vsFTPd 2\.3\.4", "critique", "vsFTPd 2.3.4 contient une backdoor (CVE-2011-2523)."),
    (r"ProFTPD 1\.3\.[0-5]\b", "élevé", "ProFTPD ancien : failles d'exécution de code connues (ex. CVE-2015-3306)."),
    (r"OpenSSH[_ ]([1-6]\.\d|7\.[0-6])", "moyen", "OpenSSH très ancien : plusieurs CVE connues, mettre à jour."),
    (r"OpenSSH[_ ](8\.[5-9]|9\.[0-7])p?", "moyen", "OpenSSH potentiellement vulnérable à regreSSHion (CVE-2024-6387) selon le patch de la distribution."),
    (r"Apache/2\.2\.", "élevé", "Apache 2.2 n'est plus maintenu depuis 2017."),
    (r"Apache/2\.4\.(49|50)\b", "critique", "Apache 2.4.49/2.4.50 : path traversal / RCE (CVE-2021-41773, CVE-2021-42013)."),
    (r"Microsoft-IIS/[5-7]\.", "élevé", "IIS très ancien, plus maintenu."),
    (r"nginx/(0\.|1\.([0-9]|1[0-9])\.)", "moyen", "nginx ancien, mettre à jour."),
    (r"PHP/[45]\.", "élevé", "PHP 4/5 n'est plus maintenu."),
    (r"lighttpd/1\.4\.([0-9]|[1-4][0-9])\b", "moyen", "lighttpd ancien (fréquent sur caméras/IoT)."),
    (r"Boa/", "élevé", "Serveur web Boa : abandonné, fréquent sur IoT vulnérables."),
    (r"GoAhead", "moyen", "Serveur GoAhead (IoT) : nombreuses failles historiques."),
    (r"Dropbear", "faible", "SSH Dropbear : typique des routeurs/IoT, vérifier la version et le mot de passe."),
    (r"SSLv3|TLSv1(\.0|\.1)?$|TLS TLSv1(\.1)? ", "moyen", "Protocole TLS obsolète."),
]


# Les ports d'impression brute ne sont plus scannés : on reconnaît les
# imprimantes par IPP (631), leur nom réseau ou leur interface web.
PRINTER_HINTS = ("printer", "imprimante", "laserjet", "officejet", "deskjet",
                 "hp http server", "epson", "brother", "canon", "kyocera",
                 "lexmark", "xerox", "ricoh", "cups")


def guess_device(host, ports):
    """Devine le type d'appareil à partir des ports, de la MAC et du nom."""
    p = set(ports)
    vendor = (host.get("vendor") or "").lower()
    name = (host.get("hostname") or "").lower()
    if host.get("is_gateway"):
        return "Routeur / box Internet"
    if "raspberry" in vendor:
        return "Raspberry Pi"
    if "synology" in vendor or {5000, 5001} <= p:
        return "NAS"
    if vendor in ("vmware", "virtualbox", "qemu/kvm", "hyper-v"):
        return "Machine virtuelle"
    banners = " ".join(b for b in host.get("ports", {}).values() if b).lower()
    if 631 in p or any(k in name or k in banners for k in PRINTER_HINTS):
        return "Imprimante"
    if 554 in p or 8554 in p:
        return "Caméra IP / NVR"
    if 62078 in p or "iphone" in name or "ipad" in name:
        return "iPhone / iPad"
    if p & {8008, 8009}:
        return "Chromecast / TV / enceinte Google"
    if 5555 in p:
        return "Appareil Android / Android TV"
    if 3389 in p or {135, 445} <= p:
        return "PC Windows"
    if 548 in p or 3689 in p or "macbook" in name or "imac" in name:
        return "Mac"
    if 1883 in p or 8123 in p:
        return "Domotique / IoT"
    if 22 in p and len(p) <= 3:
        return "Serveur / appareil Linux"
    if not p:
        return "Inconnu (aucun port ouvert, probablement smartphone ou PC protégé)"
    return "Inconnu"


def analyze_host(host):
    """Ajoute à l'hôte : type d'appareil, constats et score de risque."""
    ports = host.get("ports", {})
    findings = []

    for port, banner in ports.items():
        port = int(port)
        if port in PORT_RULES:
            service, sev, msg = PORT_RULES[port]
            findings.append({"port": port, "service": service, "severity": sev, "message": msg})
        if banner:
            for pattern, sev, msg in VERSION_RULES:
                if re.search(pattern, banner, re.I):
                    findings.append({"port": port, "service": banner[:60], "severity": sev, "message": msg})
            if "www-authenticate" not in banner.lower() and re.search(
                    r"Title: .*(admin|login|router|camera|setup|configuration)", banner, re.I):
                findings.append({"port": port, "service": "Interface web", "severity": "info",
                                 "message": "Interface d'administration web : vérifier que le mot de passe par défaut a été changé."})

    # Interface web en HTTP sans équivalent HTTPS
    http_port = next((p for p in (80, 8080, 8000, 81) if p in ports), None)
    if http_port and 443 not in ports and 8443 not in ports:
        findings.append({"port": http_port, "service": "HTTP", "severity": "faible",
                         "message": "Interface web uniquement en HTTP : mots de passe transmis en clair sur le réseau."})

    host["device"] = guess_device(host, [int(p) for p in ports])
    host["findings"] = sorted(findings, key=lambda f: -SEVERITY_ORDER[f["severity"]])
    host["risk_score"] = min(100, sum({4: 40, 3: 20, 2: 8, 1: 2, 0: 0}[SEVERITY_ORDER[f["severity"]]]
                                      for f in findings))
    return host


def service_name(port):
    port = int(port)
    if port in PORT_RULES:
        return PORT_RULES[port][0]
    return INFO_PORTS.get(port, "?")
