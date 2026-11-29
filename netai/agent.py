"""Agent IA local (Ollama) qui enquête sur le réseau et rédige le rapport.

Le modèle ne touche jamais le réseau directement : il appelle des "outils"
Python (scan complet, bannière...) que l'on exécute pour lui, avec des
garde-fous (IP limitées au réseau scanné, nombre d'étapes limité, aucune
action offensive possible).
"""

import json
import re
import urllib.error
import urllib.request

from . import rules, scanner
from .netutils import ip_allowed

OLLAMA_URL = "http://localhost:11434"

SYSTEM_PROMPT = """Tu es un analyste en sécurité réseau qui audite le réseau local de son propriétaire.
On te donne la liste des appareils découverts, leurs ports ouverts, leurs bannières et des constats générés par un moteur de règles.

Ta méthode :
1. Repère les appareils suspects, mal identifiés ou à risque.
2. Si nécessaire, utilise les outils pour creuser (scan de tous les ports d'un appareil, bannière d'un port précis). N'appelle pas d'outil inutilement : 0 à 5 appels suffisent en général.
3. Quand tu as assez d'informations, rédige le rapport final SANS appeler d'outil.

Le rapport final, en français et en Markdown, contient :
## Résumé (3-4 phrases, note globale du réseau sur 10)
## Inventaire (tableau : IP, type d'appareil, ports notables)
## Problèmes par ordre de gravité (pour chacun : appareil, risque concret, comment corriger étape par étape)
## Points positifs
Sois concret et pédagogique. N'invente aucune vulnérabilité qui ne figure pas dans les données."""

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "scan_all_ports",
            "description": "Scanne les 65535 ports TCP d'un appareil et récupère les bannières. Lent (~1 min), à réserver aux appareils suspects ou non identifiés.",
            "parameters": {
                "type": "object",
                "properties": {"ip": {"type": "string", "description": "IP de l'appareil"}},
                "required": ["ip"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "grab_banner",
            "description": "Récupère la bannière (identification du logiciel et de sa version) d'un port ouvert.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {"type": "string"},
                    "port": {"type": "integer"},
                },
                "required": ["ip", "port"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_host_details",
            "description": "Renvoie toutes les données connues sur un appareil (ports, bannières, constats).",
            "parameters": {
                "type": "object",
                "properties": {"ip": {"type": "string"}},
                "required": ["ip"],
            },
        },
    },
]


class OllamaError(RuntimeError):
    pass


def ollama_available(url=OLLAMA_URL):
    try:
        with urllib.request.urlopen(url + "/api/tags", timeout=3) as r:
            return [m["name"] for m in json.load(r).get("models", [])]
    except (urllib.error.URLError, OSError, ValueError):
        return None


def _chat(model, messages, tools=None, url=OLLAMA_URL, fmt=None):
    body = {"model": model, "messages": messages, "stream": False,
            "options": {"temperature": 0.2, "num_ctx": 16384}}
    if tools:
        body["tools"] = tools
    if fmt:
        body["format"] = fmt  # schéma JSON imposé à la réponse
    req = urllib.request.Request(url + "/api/chat", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=600) as r:
            return json.load(r)["message"]
    except urllib.error.HTTPError as e:
        raise OllamaError(f"Ollama a répondu {e.code} : {e.read().decode(errors='replace')}") from e
    except (urllib.error.URLError, OSError) as e:
        raise OllamaError(f"Impossible de joindre Ollama ({e}). Lance-le avec 'ollama serve'.") from e


def compact_summary(network):
    """Résumé compact du réseau pour tenir dans le contexte d'un petit modèle."""
    lines = [f"Réseau : {network['subnet']} | passerelle : {network.get('gateway')} | "
             f"{len(network['hosts'])} appareils"]
    for h in network["hosts"]:
        head = f"\n### {h['ip']}"
        for key in ("hostname", "vendor"):
            if h.get(key):
                head += f" | {h[key]}"
        head += f" | type deviné : {h['device']} | score risque : {h['risk_score']}/100"
        lines.append(head)
        if h["ports"]:
            for port, banner in sorted(h["ports"].items(), key=lambda x: int(x[0])):
                b = f" -> {banner[:120]}" if banner else ""
                lines.append(f"- port {port} ({rules.service_name(port)}){b}")
        else:
            lines.append("- aucun port ouvert parmi les ports courants")
        for f in h["findings"]:
            lines.append(f"  ! [{f['severity']}] port {f['port']} : {f['message']}")
    return "\n".join(lines)


class NetworkAgent:
    def __init__(self, network, subnet, model, max_steps=8, log=print):
        self.network = network
        self.subnet = subnet
        self.model = model
        self.max_steps = max_steps
        self.log = log
        self.hosts = {h["ip"]: h for h in network["hosts"]}

    # --- outils exposés au modèle -------------------------------------
    def _check_ip(self, ip):
        if not ip_allowed(ip, self.subnet):
            raise ValueError(f"{ip} est hors du réseau autorisé ({self.subnet}).")

    def tool_scan_all_ports(self, ip):
        self._check_ip(ip)
        if self.hosts.get(ip, {}).get("device") == "Imprimante":
            return ("Refusé : scan complet interdit sur une imprimante "
                    "(risque d'impressions involontaires). Les données actuelles suffisent.")
        self.log(f"   [IA] scan complet de {ip} (1-65535)...")
        ports = scanner.scan_host(ip, ports=range(1, 65536))
        host = self.hosts.setdefault(ip, {"ip": ip, "hostname": None, "mac": None, "vendor": None})
        if ip not in [h["ip"] for h in self.network["hosts"]]:
            self.network["hosts"].append(host)
        host["ports"] = {**host.get("ports", {}), **ports}
        host["full_scan"] = True
        rules.analyze_host(host)
        return self.tool_get_host_details(ip)

    def tool_grab_banner(self, ip, port):
        self._check_ip(ip)
        port = int(port)
        self.log(f"   [IA] bannière de {ip}:{port}...")
        banner = scanner.grab_banner(ip, port)
        if ip in self.hosts and banner:
            self.hosts[ip].setdefault("ports", {})[port] = banner
            rules.analyze_host(self.hosts[ip])
        return banner or "Aucune bannière (port fermé ou service silencieux)."

    def tool_get_host_details(self, ip):
        self._check_ip(ip)
        h = self.hosts.get(ip)
        if not h:
            return f"Aucun appareil connu à l'adresse {ip}."
        return json.dumps({k: h.get(k) for k in
                           ("ip", "hostname", "vendor", "device", "ports", "findings", "risk_score")},
                          ensure_ascii=False, default=str)

    def _run_tool(self, name, args):
        func = getattr(self, f"tool_{name}", None)
        if func is None:
            return f"Outil inconnu : {name}"
        try:
            return str(func(**args))
        except (TypeError, ValueError) as e:
            return f"Erreur : {e}"

    # --- boucle de l'agent -------------------------------------------
    def run(self):
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": "Voici les résultats du scan de mon réseau :\n\n"
                                        + compact_summary(self.network)},
        ]
        for step in range(self.max_steps):
            msg = _chat(self.model, messages, tools=TOOLS)
            messages.append(msg)
            calls = msg.get("tool_calls") or []
            if not calls:
                return _strip_thinking(msg.get("content", ""))
            for call in calls:
                fn = call.get("function", {})
                args = fn.get("arguments") or {}
                if isinstance(args, str):
                    try:
                        args = json.loads(args)
                    except ValueError:
                        args = {}
                result = self._run_tool(fn.get("name", ""), args)
                messages.append({"role": "tool", "tool_name": fn.get("name", ""),
                                 "content": result[:4000]})

        # Plus d'étapes disponibles : on force la rédaction du rapport.
        self.log("   [IA] limite d'étapes atteinte, rédaction du rapport...")
        messages.append({"role": "user", "content":
                         "Tu as assez d'informations. Rédige maintenant le rapport final, sans appeler d'outil."})
        return _strip_thinking(_chat(self.model, messages).get("content", ""))


def _strip_thinking(text):
    return re.sub(r"<think>.*?</think>", "", text, flags=re.S).strip()
