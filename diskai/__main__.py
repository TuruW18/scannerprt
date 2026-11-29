"""Point d'entrée : python -m diskai [options]"""

import argparse
import datetime
import json
import os
import sys
from pathlib import Path

from . import ai, clean
from .safety import is_protected
from .scan import CATEGORIES, human, scan

# Catégories jugées une par une (le reste est sans ambiguïté : caches, temp).
JUDGED = ("installeurs", "doublons", "gros")


def export(items, out_dir):
    """Écrit les candidats (JSON complet, reste sur ton PC) + un résumé à envoyer à Claude."""
    stamp = f"{datetime.datetime.now():%Y%m%d_%H%M%S}"
    cand = out_dir / f"candidats_{stamp}.json"
    for i in items:
        if len(i["files"]) == 1:
            try:
                i["mtime"] = os.path.getmtime(i["files"][0])
            except OSError:
                pass
    cand.write_text(json.dumps({"items": items}, ensure_ascii=False), encoding="utf-8")

    lines = [f"Fichier candidats : {cand.name}", "",
             "Catégories regroupées (id | catégorie | taille | dossier | détail) :"]
    for i in items:
        if i["category"] not in JUDGED:
            lines.append(f"{i['id']} | {i['category']} | {human(i['size'])} | {i['path']} | {i['info']}")
    lines += ["", "Éléments individuels (id | catégorie | taille | chemin | détail) :"]
    for i in sorted((i for i in items if i["category"] in JUDGED), key=lambda i: -i["size"])[:300]:
        lines.append(f"{i['id']} | {i['category']} | {human(i['size'])} | {i['path']} | {i['info']}")
    txt = out_dir / f"pour_claude_{stamp}.txt"
    txt.write_text("\n".join(lines), encoding="utf-8")
    return cand, txt


def apply_decisions(decisions_path, out_dir):
    """Applique un fichier de décisions (écrit par Claude) après revalidation."""
    dec = json.loads(Path(decisions_path).read_text(encoding="utf-8-sig"))
    cand_path = Path(dec["candidats"])
    if not cand_path.is_absolute():
        cand_path = out_dir / cand_path.name
    items = {i["id"]: i for i in json.loads(cand_path.read_text(encoding="utf-8-sig"))["items"]}
    reasons = dec.get("raisons", {})

    chosen = []
    for item_id in dec.get("supprimer", []):
        item = items.get(item_id)
        if not item:
            print(f"  [ignoré] {item_id} : inconnu dans {cand_path.name}")
            continue
        # Revalidation : le fichier ne doit pas avoir changé depuis le scan.
        files = [f for f in item["files"] if not is_protected(f) and os.path.isfile(f)]
        if len(item["files"]) == 1 and files:
            if (os.path.getsize(files[0]) != item["size"]
                    or abs(os.path.getmtime(files[0]) - item.get("mtime", 0)) > 2):
                print(f"  [ignoré] {item['path']} : modifié depuis le scan")
                continue
        if not files:
            continue
        item["files"] = files
        item["ai_decision"], item["ai_reason"] = "supprimer", reasons.get(item_id, "")
        chosen.append(item)

    if not chosen:
        print("Rien à supprimer.")
        return
    print(f"\nClaude propose d'envoyer {len(chosen)} éléments à la Corbeille :")
    for i in sorted(chosen, key=lambda i: -i["size"]):
        print(f"  {human(i['size']):>9}  {i['path']}" + (f"\n             -> {i['ai_reason']}" if i["ai_reason"] else ""))
    size = sum(i["size"] for i in chosen)
    if clean.ask(f"\nConfirmer l'envoi de {len(chosen)} éléments ({human(size)}) à la Corbeille ? [o/N] ") != "o":
        print("Annulé, rien n'a été supprimé.")
        return
    freed, errors = clean.delete(chosen)
    print(f"\n{human(freed)} envoyés à la Corbeille.")
    if errors:
        print(f"{errors} fichier(s) verrouillé(s) ignoré(s).")


def report(items, summary):
    out = [f"# Ménage du disque - {datetime.datetime.now():%Y-%m-%d %H:%M}", ""]
    if summary:
        out += ["## Avis de l'IA", "", summary, ""]
    out += ["## Résumé", "", "| Catégorie | Éléments | Taille | Sélectionné |", "|---|---|---|---|"]
    for cat, label in CATEGORIES.items():
        group = [i for i in items if i["category"] == cat]
        if group:
            sel = sum(i["size"] for i in group if i["selected"])
            out.append(f"| {label} | {len(group)} | {human(sum(i['size'] for i in group))} | {human(sel)} |")
    out += ["", "## Détail", ""]
    for cat, label in CATEGORIES.items():
        group = sorted((i for i in items if i["category"] == cat), key=lambda i: -i["size"])
        if not group:
            continue
        out += [f"### {label}", ""]
        for i in group[:100]:
            mark = "x" if i["selected"] else " "
            line = f"- [{mark}] {human(i['size'])} `{i['path']}` {i['info']}"
            if i.get("ai_decision"):
                line += f" - **IA : {i['ai_decision']}** ({i['ai_reason']})"
            out.append(line)
        if len(group) > 100:
            out.append(f"- ... et {len(group) - 100} autres")
        out.append("")
    return "\n".join(out)


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(prog="diskai", description="Ménage du disque assisté par IA locale.")
    ap.add_argument("--roots", nargs="+", default=[str(Path.home())],
                    help="Dossiers à analyser (défaut : ton dossier utilisateur)")
    ap.add_argument("--model", default="qwen3.5:4b", help="Modèle Ollama")
    ap.add_argument("--no-ai", action="store_true", help="Sans avis de l'IA")
    ap.add_argument("--clean", action="store_true",
                    help="Proposer la suppression (sinon : rapport seulement, rien n'est supprimé)")
    ap.add_argument("--out", default="rapports", help="Dossier du rapport")
    ap.add_argument("--export", action="store_true",
                    help="Prépare la liste à envoyer à Claude (rien n'est supprimé)")
    ap.add_argument("--apply", metavar="DECISIONS.json",
                    help="Applique les décisions de Claude (avec confirmation, vers la Corbeille)")
    args = ap.parse_args()
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.apply:
        if clean.send2trash is None:
            sys.exit("Installe d'abord : pip install send2trash")
        apply_decisions(args.apply, out_dir)
        return

    if args.clean and clean.send2trash is None:
        sys.exit("Pour supprimer (vers la Corbeille), installe d'abord : pip install send2trash")

    print("[1/3] Recherche des fichiers inutiles...")
    items = scan(args.roots)
    total = sum(i["size"] for i in items)
    print(f"   {len(items)} candidats, {human(total)} au total.")
    if not items:
        print("Rien à nettoyer.")
        return

    if args.export:
        cand, txt = export(items, out_dir)
        print(f"\nEnvoie ce fichier à Claude : {txt}")
        print(f"(Garde {cand.name} sur ton PC, il servira pour --apply.)")
        return

    summary = None
    if args.no_ai:
        print("[2/3] Mode sans IA.")
    elif ai.ollama_available() is None:
        print("[2/3] Ollama injoignable : on continue sans avis de l'IA.")
    else:
        print(f"[2/3] Avis de l'IA ({args.model})...")
        try:
            summary = ai.review(items, args.model)
        except ai.OllamaError as e:
            print(f"   Erreur IA : {e}")

    path = out_dir / f"menage_{datetime.datetime.now():%Y%m%d_%H%M%S}.md"
    path.write_text(report(items, summary), encoding="utf-8")
    selected = sum(i["size"] for i in items if i["selected"])
    print(f"[3/3] Rapport : {path}")
    print(f"   Récupérable sans risque (présélection) : {human(selected)}")
    if summary:
        print(f"\n   IA : {summary}")

    if not args.clean:
        print("\nRien n'a été supprimé. Relance avec --clean pour faire le ménage.")
        return

    chosen = clean.choose(items)
    if not chosen:
        print("\nRien n'a été supprimé.")
        return
    size = sum(i["size"] for i in chosen)
    if clean.ask(f"\nConfirmation finale : envoyer {len(chosen)} éléments ({human(size)}) "
                 "à la Corbeille ? [o/N] ") != "o":
        print("Annulé, rien n'a été supprimé.")
        return
    freed, errors = clean.delete(chosen)
    print(f"\n{human(freed)} envoyés à la Corbeille.")
    if errors:
        print(f"{errors} fichier(s) verrouillé(s) ignoré(s) (ferme ton navigateur et relance).")
    print("Vide la Corbeille pour libérer réellement l'espace (après avoir vérifié).")


if __name__ == "__main__":
    main()
