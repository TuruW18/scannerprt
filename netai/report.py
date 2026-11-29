"""Rapport de secours, généré sans IA (si Ollama n'est pas disponible)."""

from . import rules


def rule_based_report(network):
    hosts = sorted(network["hosts"], key=lambda h: -h["risk_score"])
    all_findings = [(h, f) for h in hosts for f in h["findings"] if f["severity"] != "info"]
    worst = max((h["risk_score"] for h in hosts), default=0)
    note = max(0, 10 - round(sum(h["risk_score"] for h in hosts) / 25))

    out = [f"# Rapport réseau {network['subnet']}", "",
           f"*Scan du {network['date']} - rapport généré par le moteur de règles (sans IA).*", "",
           "## Résumé", "",
           f"- **{len(hosts)}** appareils trouvés, **{len(all_findings)}** problèmes détectés.",
           f"- Appareil le plus à risque : score {worst}/100.",
           f"- Note globale estimée : **{note}/10**.", "",
           "## Inventaire", "",
           "| IP | Nom | Type | Ports ouverts | Risque |",
           "|---|---|---|---|---|"]
    for h in sorted(network["hosts"], key=lambda h: tuple(map(int, h["ip"].split(".")))):
        ports = ", ".join(f"{p} ({rules.service_name(p)})" for p in sorted(h["ports"], key=int)) or "-"
        name = h.get("hostname") or h.get("vendor") or "-"
        out.append(f"| {h['ip']} | {name} | {h['device']} | {ports} | {h['risk_score']}/100 |")

    out += ["", "## Problèmes par ordre de gravité", ""]
    if not all_findings:
        out.append("Aucun problème notable détecté sur les ports courants.")
    for h, f in sorted(all_findings, key=lambda x: -rules.SEVERITY_ORDER[x[1]["severity"]]):
        out.append(f"- **[{f['severity'].upper()}]** {h['ip']} ({h['device']}), "
                   f"port {f['port']} / {f['service']} : {f['message']}")

    out += ["", "## Détail des services", ""]
    for h in hosts:
        if not h["ports"]:
            continue
        out.append(f"### {h['ip']} - {h['device']}")
        for p, banner in sorted(h["ports"].items(), key=lambda x: int(x[0])):
            out.append(f"- `{p}` {rules.service_name(p)}" + (f" : `{banner}`" if banner else ""))
        out.append("")
    return "\n".join(out)
