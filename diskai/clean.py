"""Suppression interactive : tout passe par la Corbeille, après confirmation."""

import os

from .safety import is_protected
from .scan import CATEGORIES, PRESELECTED, human

try:
    from send2trash import send2trash
except ImportError:  # dépendance optionnelle
    send2trash = None


def ask(question, default="n"):
    try:
        rep = input(question).strip().lower()
    except EOFError:
        return default
    return rep or default


def _describe(item):
    txt = f"{human(item['size']):>9}  {item['path']}"
    if item["info"]:
        txt += f"  ({item['info']})"
    if item.get("ai_decision"):
        txt += f"\n             IA : {item['ai_decision']} - {item['ai_reason']}"
    return txt


def choose(items):
    """Fait valider chaque catégorie par l'utilisateur. Renvoie les éléments retenus."""
    chosen = []
    for cat, label in CATEGORIES.items():
        group = [i for i in items if i["category"] == cat]
        if not group:
            continue
        print(f"\n=== {label} : {len(group)} éléments, {human(sum(i['size'] for i in group))} ===")

        if cat not in PRESELECTED:
            # Gros fichiers : toujours un par un, "non" par défaut.
            for i in sorted(group, key=lambda i: -i["size"]):
                print("  " + _describe(i))
                if ask("  Envoyer à la Corbeille ? [o/N] ") == "o":
                    chosen.append(i)
            continue

        selected = [i for i in group if i["selected"]]
        protected = [i for i in group if not i["selected"]]
        for i in sorted(selected, key=lambda i: -i["size"])[:10]:
            print("  " + _describe(i))
        if len(selected) > 10:
            print(f"  ... et {len(selected) - 10} autres")
        if protected:
            print(f"  ({len(protected)} élément(s) protégé(s) par l'IA, non sélectionnés)")
        if not selected:
            continue
        rep = ask(f"  Envoyer ces {len(selected)} éléments ({human(sum(i['size'] for i in selected))}) "
                  "à la Corbeille ? [o]ui / [N]on / [d]étail un par un : ")
        if rep == "o":
            chosen += selected
        elif rep == "d":
            for i in group:
                print("  " + _describe(i))
                default = "o" if i["selected"] else "n"
                if ask(f"  Supprimer ? [{'O/n' if default == 'o' else 'o/N'}] ", default) == "o":
                    chosen.append(i)
    return chosen


def delete(chosen):
    """Envoie les fichiers à la Corbeille. Renvoie (taille libérée, erreurs)."""
    if send2trash is None:
        raise RuntimeError("Le module send2trash est requis : pip install send2trash")

    targets = {f for i in chosen for f in i["files"]}
    freed, errors = 0, 0
    for item in chosen:
        # Dernière vérification : l'original d'un doublon doit survivre.
        orig = item.get("original")
        if orig and (orig in targets or not os.path.exists(orig)):
            print(f"  [sauté] {item['path']} : l'original n'est plus garanti.")
            continue
        for f in item["files"]:
            if is_protected(f) or not os.path.isfile(f):
                continue
            try:
                size = os.path.getsize(f)
                send2trash(f)
                freed += size
            except OSError:
                errors += 1  # fichier verrouillé (navigateur ouvert...) : on passe
    return freed, errors
