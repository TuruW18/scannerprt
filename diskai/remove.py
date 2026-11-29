"""Suppression de dossiers de logiciels, en sauvant d'abord photos et vidéos.

Usage : python -m diskai.remove "C:\\chemin\\dossier" "C:\\chemin\\fichier.zip" ...

Pour chaque dossier :
  1. refus si c'est un dossier système, Kali, VS Code, ou le dossier utilisateur ;
  2. toutes les photos et vidéos trouvées dedans sont DÉPLACÉES dans
     Documents/Medias_sauvegardes/<nom du dossier>/ (arborescence conservée) ;
  3. le reste du dossier part à la Corbeille, après confirmation.
"""

import os
import shutil
import sys
from pathlib import Path

from .clean import ask, send2trash
from .safety import MEDIA_EXTENSIONS, PROTECTED_WORDS, is_protected
from .scan import human

FORBIDDEN_NAMES = {"windows", "program files", "program files (x86)", "programdata",
                   "users", "system32", "appdata", "local", "roaming", "documents",
                   "desktop", "downloads", "pictures", "videos", "music", "onedrive"}


def check(folder):
    """Renvoie un message d'erreur si le dossier ne doit pas être supprimé."""
    p = Path(folder).resolve()
    low = str(p).lower()
    if not p.exists():
        return "n'existe pas"
    if p.is_file():
        if is_protected(p):
            return "fichier protégé (Kali, VS Code, photo, vidéo, VM, système)"
        return None
    if not p.is_dir():
        return "n'est ni un fichier ni un dossier"
    if any(w in low for w in PROTECTED_WORDS):
        return "protégé (Kali, VS Code, photos)"
    if p == Path.home().resolve() or p == Path(p.anchor) or len(p.parts) <= 3:
        return "trop proche de la racine ou du dossier utilisateur"
    if p.name.lower() in FORBIDDEN_NAMES:
        return "dossier système ou dossier personnel principal"
    return None


def inventory(folder):
    if os.path.isfile(folder):
        return [], os.path.getsize(folder), 1
    medias, size, count = [], 0, 0
    for root, dirs, files in os.walk(folder, followlinks=False):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
        for f in files:
            path = os.path.join(root, f)
            try:
                size += os.path.getsize(path)
            except OSError:
                continue
            count += 1
            if Path(f).suffix.lower() in MEDIA_EXTENSIONS:
                medias.append(path)
    return medias, size, count


def rescue(folder, medias, backup_root):
    """Déplace photos/vidéos hors du dossier avant suppression."""
    dest_root = backup_root / Path(folder).name
    for m in medias:
        dest = dest_root / Path(m).relative_to(folder)
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            dest = dest.with_name(f"{dest.stem}_{abs(hash(m)) % 10**6}{dest.suffix}")
        shutil.move(m, dest)
    return dest_root


def trash_tree(path):
    """Envoie path à la Corbeille. Si Windows refuse le bloc entier, réessaie
    élément par élément pour tout supprimer sauf les fichiers bloquants, et
    renvoie la liste [(chemin, erreur)] de ce qui n'a pas pu partir."""
    try:
        send2trash(path)
        return []
    except OSError as e:
        if not os.path.isdir(path) or os.path.islink(path):
            return [(path, str(e))]
        first_error = str(e)
    failures = []
    try:
        children = [c.path for c in os.scandir(path)]
    except OSError as e:
        return [(path, str(e))]
    if not children:  # dossier vide refusé : c'est lui le problème
        return [(path, first_error)]
    for child in children:
        failures += trash_tree(child)
    if not failures:
        try:
            send2trash(path)  # le dossier, maintenant vide
        except OSError as e:
            failures.append((path, str(e)))
    return failures


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    folders = sys.argv[1:]
    if not folders:
        sys.exit(__doc__)
    if send2trash is None:
        sys.exit("Installe d'abord : pip install send2trash")

    backup_root = Path.home() / "Documents" / "Medias_sauvegardes"
    plan = []
    for f in folders:
        err = check(f)
        if err:
            print(f"[refusé] {f} : {err}")
            continue
        medias, size, count = inventory(f)
        plan.append((f, medias, size))
        print(f"\n{f}\n   {count} fichier(s), {human(size)}")
        if medias:
            print(f"   {len(medias)} photo(s)/vidéo(s) seront mises à l'abri dans {backup_root / Path(f).name}")

    if not plan:
        return
    total = sum(s for _, _, s in plan)
    if ask(f"\nEnvoyer ces {len(plan)} élément(s) ({human(total)}) à la Corbeille ? [o/N] ") != "o":
        print("Annulé, rien n'a été touché.")
        return
    for f, medias, _ in plan:
        if medias:
            dest = rescue(f, medias, backup_root)
            print(f"   {len(medias)} média(s) sauvés dans {dest}")
        # Vérification finale : plus aucun média dans le dossier.
        left, _, _ = inventory(f)
        if left:
            print(f"[annulé] {f} : {len(left)} média(s) n'ont pas pu être déplacés, dossier conservé.")
            continue
        failures = trash_tree(str(Path(f).resolve()))
        if not failures:
            print(f"[ok] {f} -> Corbeille")
            continue
        print(f"[partiel] {f} : {len(failures)} élément(s) n'ont pas pu partir :")
        for path, err in failures[:10]:
            print(f"     {path}\n        -> {err}")
        if len(failures) > 10:
            print(f"     ... et {len(failures) - 10} autres")
        print("   Cause probable : fichier utilisé par un programme ou un service. "
              "Ferme-le (ou redémarre) puis relance la même commande.")


if __name__ == "__main__":
    main()
