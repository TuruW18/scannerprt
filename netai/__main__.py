"""Point d'entrée : python -m netai [options]"""

import argparse
import datetime
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import agent, discovery, rules, scanner
from .netutils import default_gateway, guess_subnet, validate_subnet
from .report import rule_based_report


def progress_bar(done, total):
    width = 30
    filled = width * done // total
    sys.stdout.write(f"\r   [{'#' * filled}{'.' * (width - filled)}] {done}/{total}")
    sys.stdout.flush()
    if done == total:
        print()


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # accents dans la console Windows

    ap = argparse.ArgumentParser(prog="netai", description="Analyse IA de ton réseau local (100 % local avec Ollama).")
    ap.add_argument("--subnet", help="Réseau à analyser, ex. 192.168.1.0/24 (détecté automatiquement sinon)")
    ap.add_argument("--model", default="qwen3.5:4b", help="Modèle Ollama (défaut : qwen3.5:4b)")
    ap.add_argument("--no-ai", action="store_true", help="Rapport par règles uniquement, sans Ollama")
    ap.add_argument("--max-steps", type=int, default=8, help="Nombre max d'actions de l'IA (défaut : 8)")
    ap.add_argument("--out", default="rapports", help="Dossier de sortie (défaut : rapports)")
    args = ap.parse_args()

    try:
        subnet = validate_subnet(args.subnet) if args.subnet else guess_subnet()
        validate_subnet(str(subnet))
    except ValueError as e:
        sys.exit(f"Erreur : {e}")

    gateway = default_gateway()
    start = time.time()
    print(f"[1/4] Découverte des appareils sur {subnet}...")
    hosts = discovery.discover(subnet, progress=progress_bar)
    print(f"   {len(hosts)} appareil(s) trouvé(s).")
    if not hosts:
        sys.exit("Aucun appareil trouvé. Vérifie le réseau (--subnet) et ton pare-feu.")

    print(f"[2/4] Scan des {len(scanner.COMMON_PORTS)} ports courants + bannières...")
    with ThreadPoolExecutor(max_workers=8) as pool:
        for h, ports in zip(hosts, pool.map(lambda h: scanner.scan_host(h["ip"]), hosts)):
            h["ports"] = ports
            h["is_gateway"] = h["ip"] == gateway
            rules.analyze_host(h)
            print(f"   {h['ip']:<15} {h['device']:<40} ports : "
                  f"{', '.join(map(str, ports)) or '-'}")

    network = {
        "subnet": str(subnet),
        "gateway": gateway,
        "date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "hosts": hosts,
    }

    report = None
    if not args.no_ai:
        models = agent.ollama_available()
        if models is None:
            print("[3/4] Ollama injoignable : rapport sans IA (lance 'ollama serve' pour l'IA).")
        elif not any(m == args.model or m.split(":")[0] == args.model for m in models):
            print(f"[3/4] Modèle '{args.model}' absent. Installe-le avec : ollama pull {args.model}")
            print(f"      Modèles disponibles : {', '.join(models) or 'aucun'}")
        else:
            print(f"[3/4] L'IA ({args.model}) analyse le réseau...")
            try:
                report = agent.NetworkAgent(network, subnet, args.model,
                                            max_steps=args.max_steps).run()
            except agent.OllamaError as e:
                print(f"   Erreur IA : {e}")
    else:
        print("[3/4] Mode sans IA.")

    if not report:
        report = rule_based_report(network)

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    md_path = out_dir / f"rapport_{stamp}.md"
    json_path = out_dir / f"scan_{stamp}.json"
    md_path.write_text(report, encoding="utf-8")
    json_path.write_text(json.dumps(network, ensure_ascii=False, indent=2, default=str), encoding="utf-8")

    print(f"[4/4] Terminé en {time.time() - start:.0f} s.")
    print(f"   Rapport : {md_path}")
    print(f"   Données : {json_path}\n")
    print(report)


if __name__ == "__main__":
    main()
