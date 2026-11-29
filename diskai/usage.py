"""Carte de l'occupation du disque : où sont passés les gigaoctets ?

Usage :
    python -m diskai.usage            # disque C: (ou / hors Windows)
    python -m diskai.usage --min 2    # n'afficher que les dossiers de plus de 2 Go
    python -m diskai.usage D:\\        # autre disque ou dossier

Lecture seule : rien n'est supprimé ni modifié.
"""

import argparse
import datetime
import os
import shutil
import stat
import sys
import time
from pathlib import Path

from .scan import GB, human

IS_WINDOWS = os.name == "nt"
_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class Node:
    __slots__ = ("path", "size", "children", "denied")

    def __init__(self, path):
        self.path, self.size, self.children, self.denied = path, 0, [], False


def measure(root, progress):
    """Calcule la taille de chaque dossier (sans suivre les jonctions/liens)."""
    counter = [0, time.time()]

    def visit(path):
        node = Node(path)
        try:
            with os.scandir(path) as it:
                entries = list(it)
        except OSError:
            node.denied = True
            return node
        for e in entries:
            try:
                st = e.stat(follow_symlinks=False)
                if e.is_symlink() or getattr(st, "st_file_attributes", 0) & _REPARSE:
                    continue
                if e.is_dir(follow_symlinks=False):
                    child = visit(e.path)
                    node.children.append(child)
                    node.size += child.size
                else:
                    node.size += st.st_size
                    counter[0] += 1
            except OSError:
                continue
        if time.time() - counter[1] > 2:
            counter[1] = time.time()
            progress(f"\r   {counter[0]:,} fichiers analysés...".replace(",", " "))
        return node

    return visit(root)


def show(node, min_size, depth=0, max_depth=6, out=print):
    """Affiche l'arbre des dossiers dont la taille dépasse min_size."""
    for child in sorted(node.children, key=lambda c: -c.size):
        if child.size < min_size:
            break
        name = os.path.basename(child.path.rstrip("\\/")) or child.path
        out(f"{'   ' * depth}{human(child.size):>9}  {name}")
        if depth + 1 < max_depth:
            show(child, min_size, depth + 1, max_depth, out)


def known_consumers(home):
    """Gros consommateurs connus, à vérifier en priorité."""
    local = Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local"))
    checks = [
        ("Modèles Ollama", home / ".ollama" / "models"),
        ("Modèles LM Studio", home / ".lmstudio" / "models"),
        ("Modèles LM Studio (ancien emplacement)", home / ".cache" / "lm-studio" / "models"),
        ("Modèles Hugging Face", home / ".cache" / "huggingface"),
        ("Docker Desktop", local / "Docker"),
        ("Ancienne installation de Windows", Path("C:/Windows.old")),
        ("Cache des mises à jour Windows", Path("C:/Windows/SoftwareDistribution/Download")),
        ("Steam (jeux)", Path("C:/Program Files (x86)/Steam/steamapps")),
        ("Epic Games", Path("C:/Program Files/Epic Games")),
        ("Téléchargements Telegram", home / "Downloads" / "Telegram Desktop"),
    ]
    return [(label, p) for label, p in checks if p.exists()]


def folder_size(path):
    total = 0
    for root, dirs, files in os.walk(path, followlinks=False):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
            except OSError:
                pass
    return total


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(prog="diskai.usage", description="Carte de l'occupation du disque.")
    ap.add_argument("root", nargs="?", default="C:\\" if IS_WINDOWS else "/")
    ap.add_argument("--min", type=float, default=1.0, help="Taille minimale affichée en Go (défaut : 1)")
    ap.add_argument("--out", default="rapports", help="Dossier du rapport")
    args = ap.parse_args()

    lines = []

    def out(text=""):
        print(text)
        lines.append(text)

    total, used, free = shutil.disk_usage(args.root)
    out(f"Disque {args.root} : {human(total)} au total, {human(used)} utilisés, {human(free)} libres "
        f"({free * 100 // total} %)")
    out(f"Objectif 3/4 libre : {human(total * 3 // 4)} libres -> il faut libérer "
        f"{human(max(0, total * 3 // 4 - free))}\n")

    # Fichiers système à la racine (hibernation, mémoire virtuelle)
    if IS_WINDOWS:
        try:
            with os.scandir(args.root) as it:
                for e in it:
                    if e.name.lower() in ("hiberfil.sys", "pagefile.sys", "swapfile.sys"):
                        out(f"{human(e.stat(follow_symlinks=False).st_size):>9}  {e.name} (fichier système)")
        except OSError:
            pass

    out("\nGros consommateurs connus :")
    for label, p in known_consumers(Path.home()):
        out(f"{human(folder_size(p)):>9}  {label}  ({p})")
    if IS_WINDOWS:
        packages = Path(os.environ.get("LOCALAPPDATA", "")) / "Packages"
        for vhdx in packages.glob("*/LocalState/*.vhdx") if packages.is_dir() else []:
            tag = "PROTÉGÉ (Kali)" if "kali" in str(vhdx).lower() else "distribution WSL"
            out(f"{human(vhdx.stat().st_size):>9}  Disque WSL {tag}  ({vhdx})")

    out(f"\nAnalyse complète de {args.root} (plusieurs minutes)...")
    tree = measure(args.root, lambda s: (sys.stdout.write(s), sys.stdout.flush()))
    print()
    out(f"\nDossiers de plus de {args.min:g} Go :")
    show(tree, args.min * GB, out=out)
    out(f"\nTotal mesuré : {human(tree.size)} (l'écart avec l'espace utilisé vient des dossiers "
        "inaccessibles sans droits administrateur et des fichiers système).")
    out("Note : WinSxS paraît plus gros qu'il n'est (fichiers partagés avec System32).")

    path = Path(args.out)
    path.mkdir(parents=True, exist_ok=True)
    path = path / f"occupation_{datetime.datetime.now():%Y%m%d_%H%M%S}.txt"
    path.write_text("\n".join(lines), encoding="utf-8")
    print(f"\nRapport : {path}\nRien n'a été supprimé.")


if __name__ == "__main__":
    main()
