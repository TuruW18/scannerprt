"""Liste de tous les fichiers téléchargés, du plus gros au plus petit.

Usage :
    python -m diskai.downloads              # dossier Téléchargements
    python -m diskai.downloads --partout    # + fichiers téléchargés déplacés ailleurs
    python -m diskai.downloads --top 100    # nombre de lignes affichées

Lecture seule : rien n'est supprimé ni modifié.

Sous Windows, chaque fichier venant d'Internet porte une marque cachée
("Mark of the Web", flux NTFS Zone.Identifier) qui contient souvent l'adresse
du site d'origine. --partout s'en sert pour retrouver les téléchargements
rangés ailleurs que dans Téléchargements.
"""

import argparse
import csv
import datetime
import os
import sys
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlparse

from .safety import MEDIA_EXTENSIONS, PHOTO_EXTENSIONS, is_protected
from .scan import walk, human

IS_WINDOWS = os.name == "nt"

TYPES = {
    "Installeur": {".exe", ".msi", ".msix", ".appx", ".appxbundle", ".msixbundle"},
    "Archive": {".zip", ".rar", ".7z", ".tar", ".gz", ".xz", ".bz2", ".tgz"},
    "ROM/Jeu": {".nsp", ".xci", ".nca", ".nro", ".3ds", ".cia", ".wbfs", ".rvz", ".gcm"},
    "Composant": {".dll", ".so", ".dylib", ".sys"},
    "Image disque": {".iso", ".img", ".vhd", ".vhdx", ".vmdk", ".vdi", ".ova", ".image"},
    "Document": {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt",
                 ".ods", ".odp", ".txt", ".rtf", ".csv", ".md", ".epub"},
    "Audio": {".mp3", ".wav", ".flac", ".ogg", ".m4a", ".aac", ".opus"},
    "Code": {".py", ".js", ".ts", ".c", ".cpp", ".h", ".java", ".jar", ".json",
             ".xml", ".html", ".css", ".sh", ".ps1", ".whl"},
}


def file_type(path, downloads=None):
    ext = Path(path).suffix.lower()
    if ext in TYPES["Installeur"] and downloads and Path(path).parent != Path(downloads):
        return "Programme"  # .exe dans un sous-dossier : partie d'un logiciel
    if ext in PHOTO_EXTENSIONS:
        return "Photo/Image"
    if ext in MEDIA_EXTENSIONS:
        return "Vidéo"
    for name, exts in TYPES.items():
        if ext in exts:
            return name
    return "Autre"


def parse_zone_identifier(text):
    """Extrait {zone, url, referrer} d'un flux Zone.Identifier."""
    info = {}
    for line in text.splitlines():
        key, _, value = line.partition("=")
        key = key.strip().lower()
        if key == "zoneid":
            info["zone"] = value.strip()
        elif key == "hosturl":
            info["url"] = value.strip()
        elif key == "referrerurl":
            info["referrer"] = value.strip()
    return info


def mark_of_the_web(path):
    """Renvoie les infos de téléchargement d'un fichier, ou None (Windows uniquement)."""
    if not IS_WINDOWS:
        return None
    try:
        with open(path + ":Zone.Identifier", encoding="utf-8", errors="replace") as f:
            return parse_zone_identifier(f.read())
    except OSError:
        return None


def source(motw):
    if not motw:
        return ""
    url = motw.get("url") or motw.get("referrer") or ""
    host = urlparse(url).netloc if url.startswith(("http://", "https://")) else ""
    return host or ("Internet" if motw.get("zone") == "3" else "")


def collect(downloads, everywhere=False, roots=()):
    """Liste des fichiers téléchargés : dicts {path, size, mtime, type, source, folder}."""
    files = {}
    # Téléchargements : tout, y compris photos et vidéos (simple lecture).
    for root, dirs, names in os.walk(downloads, followlinks=False):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
        for n in names:
            p = os.path.join(root, n)
            try:
                st = os.stat(p, follow_symlinks=False)
            except OSError:
                continue
            files[p] = (st.st_size, st.st_mtime)

    if everywhere:
        for r in roots:
            for p, size, mtime in walk(r):
                if p not in files and mark_of_the_web(p):
                    files[p] = (size, mtime)

    rows = []
    dl = Path(downloads)
    for p, (size, mtime) in files.items():
        try:
            rel = Path(p).relative_to(dl)
            folder = rel.parts[0] if len(rel.parts) > 1 else "(racine)"
            where = "Téléchargements"
        except ValueError:
            folder, where = "", "Ailleurs"
        rows.append({
            "path": p, "size": size, "mtime": mtime, "type": file_type(p, downloads),
            "source": source(mark_of_the_web(p)), "folder": folder, "where": where,
            "protected": is_protected(p),
        })
    rows.sort(key=lambda r: -r["size"])
    return rows


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(prog="diskai.downloads",
                                 description="Liste les fichiers téléchargés, du plus gros au plus petit.")
    ap.add_argument("--partout", action="store_true",
                    help="Chercher aussi les fichiers téléchargés rangés ailleurs (Windows)")
    ap.add_argument("--top", type=int, default=50, help="Lignes affichées (défaut : 50)")
    ap.add_argument("--out", default="rapports", help="Dossier du rapport")
    args = ap.parse_args()

    downloads = Path.home() / "Downloads"
    if args.partout and not IS_WINDOWS:
        print("(--partout ne fonctionne que sous Windows : marque de téléchargement NTFS)")
    print(f"Analyse de {downloads}" + (" et de ton dossier utilisateur..." if args.partout else "..."))
    rows = collect(downloads, everywhere=args.partout and IS_WINDOWS, roots=[Path.home()])
    if not rows:
        print("Aucun fichier trouvé.")
        return
    total = sum(r["size"] for r in rows)
    print(f"{len(rows)} fichiers, {human(total)} au total.\n")

    # Classement des fichiers
    print(f"{'#':>4}  {'Taille':>9}  {'Date':10}  {'Type':12}  Fichier")
    for i, r in enumerate(rows[:args.top], 1):
        date = datetime.datetime.fromtimestamp(r["mtime"]).strftime("%Y-%m-%d")
        lock = " [protégé]" if r["protected"] else ""
        src = f"  <- {r['source']}" if r["source"] else ""
        print(f"{i:>4}  {human(r['size']):>9}  {date}  {r['type']:12}  {r['path']}{lock}{src}")
    if len(rows) > args.top:
        print(f"      ... et {len(rows) - args.top} autres (voir le fichier CSV)")

    # Résumés : par dossier (archives décompressées) et par type
    by_folder, by_type = defaultdict(int), defaultdict(int)
    for r in rows:
        if r["where"] == "Téléchargements":
            by_folder[r["folder"]] += r["size"]
        by_type[r["type"]] += r["size"]
    print("\nPar dossier dans Téléchargements :")
    for name, size in sorted(by_folder.items(), key=lambda x: -x[1])[:15]:
        print(f"  {human(size):>9}  {name}")
    print("\nPar type :")
    for name, size in sorted(by_type.items(), key=lambda x: -x[1]):
        print(f"  {human(size):>9}  {name}")

    # CSV complet (s'ouvre dans Excel : séparateur ; et encodage avec BOM)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    csv_path = out / f"telechargements_{datetime.datetime.now():%Y%m%d_%H%M%S}.csv"
    with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(["Rang", "Taille (octets)", "Taille", "Date", "Type", "Emplacement",
                    "Dossier", "Source", "Protégé", "Chemin"])
        for i, r in enumerate(rows, 1):
            w.writerow([i, r["size"], human(r["size"]),
                        datetime.datetime.fromtimestamp(r["mtime"]).strftime("%Y-%m-%d"),
                        r["type"], r["where"], r["folder"], r["source"],
                        "oui" if r["protected"] else "", r["path"]])
    print(f"\nListe complète : {csv_path}")
    print("Rien n'a été supprimé.")


if __name__ == "__main__":
    main()
