"""Recherche des fichiers candidats à la suppression (règles sûres, sans IA)."""

import hashlib
import os
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path

from .safety import is_protected, skip_dir

DAY = 86400
MB = 1024 ** 2
GB = 1024 ** 3

INSTALLER_EXT = {".exe", ".msi", ".msix", ".appx"}
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".iso", ".img", ".tar", ".gz"}

# Doublons : uniquement des documents personnels, jamais des fichiers internes
# d'un logiciel (supprimer une DLL ou un .jar "en double" casse l'application).
DUP_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt",
           ".ods", ".odp", ".rtf", ".jpg", ".jpeg", ".png", ".gif", ".bmp",
           ".heic", ".webp", ".tif", ".tiff", ".zip", ".rar", ".7z", ".iso",
           ".mp3", ".flac", ".m4a"}
APP_DIR_HINTS = {"media", "mods", "lib", "libs", "bin", "data", "extensions",
                 "node_modules", "site-packages", "assets", "resources", "sound",
                 "fonts", "images", "docs", "plugins", "packages", "storage", "cache"}


def _personal_file(path):
    """Fichier personnel (pas un composant de logiciel) : seul cas où un doublon est proposé."""
    p = Path(path)
    if p.suffix.lower() not in DUP_EXT:
        return False
    parts = [x.lower() for x in p.parent.parts]
    return not any(x.startswith(".") or x in APP_DIR_HINTS for x in parts)

CATEGORIES = {
    "temp": "Fichiers temporaires (> 2 jours)",
    "cache_nav": "Caches des navigateurs",
    "cache_dev": "Caches de développement (pip, npm, yarn...)",
    "crash": "Rapports de plantage",
    "installeurs": "Vieux installeurs dans Téléchargements (> 30 jours)",
    "doublons": "Doublons (une copie est toujours conservée)",
    "gros": "Gros fichiers non modifiés depuis 6 mois (à vérifier)",
}
# Catégories cochées par défaut ; "gros" ne l'est jamais.
PRESELECTED = {"temp", "cache_nav", "cache_dev", "crash", "installeurs", "doublons"}


def human(size):
    for unit in ("o", "Ko", "Mo", "Go"):
        if size < 1024:
            return f"{size:.0f} {unit}" if unit == "o" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} To"


def walk(root, skip_dirs=True):
    """Parcourt root et renvoie (chemin, taille, mtime) pour chaque fichier."""
    stack = [str(root)]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                entries = list(it)
        except OSError:
            continue
        for e in entries:
            try:
                if e.is_dir(follow_symlinks=False):
                    if not (skip_dirs and skip_dir(e)) and not is_protected(e.path):
                        stack.append(e.path)
                elif e.is_file(follow_symlinks=False) and not is_protected(e.path):
                    st = e.stat(follow_symlinks=False)
                    yield e.path, st.st_size, st.st_mtime
            except OSError:
                continue


def cache_dirs():
    """Dossiers de cache connus, par catégorie."""
    home = Path.home()
    local = Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local"))
    roaming = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
    dirs = {"cache_nav": [], "cache_dev": [], "crash": []}

    for browser in ("Google/Chrome", "Microsoft/Edge", "BraveSoftware/Brave-Browser"):
        user_data = local / browser / "User Data"
        if user_data.is_dir():
            for profile in user_data.iterdir():
                for sub in ("Cache", "Code Cache", "GPUCache", "Service Worker/CacheStorage"):
                    dirs["cache_nav"].append(profile / sub)
    ff = local / "Mozilla" / "Firefox" / "Profiles"
    if ff.is_dir():
        dirs["cache_nav"] += [p / "cache2" for p in ff.iterdir()]

    dirs["cache_dev"] += [local / "pip" / "cache", local / "npm-cache", roaming / "npm-cache",
                          local / "Yarn" / "Cache", home / ".cache" / "pip"]
    dirs["crash"] += [local / "CrashDumps"]
    return {cat: [d for d in ds if d.is_dir() and not is_protected(d)] for cat, ds in dirs.items()}


def _hash(path, limit=None):
    h = hashlib.blake2b(digest_size=16)
    with open(path, "rb") as f:
        if limit:
            h.update(f.read(limit))
        else:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    return h.hexdigest()


def find_duplicates(files, min_size=MB):
    """Groupes de fichiers identiques (même taille, puis même contenu)."""
    by_size = defaultdict(list)
    for path, size, mtime in files:
        if size >= min_size:
            by_size[size].append((path, mtime))
    groups = []
    for size, paths in by_size.items():
        if len(paths) < 2:
            continue
        # Hash rapide des premiers 64 Ko, puis hash complet si ça colle.
        partial = defaultdict(list)
        for path, mtime in paths:
            try:
                partial[_hash(path, 65536)].append((path, mtime))
            except OSError:
                pass
        for cands in partial.values():
            if len(cands) < 2:
                continue
            full = defaultdict(list)
            for path, mtime in cands:
                try:
                    full[_hash(path)].append((path, mtime))
                except OSError:
                    pass
            for same in full.values():
                if len(same) > 1:
                    same.sort(key=lambda x: (x[1], len(x[0])))  # garde le plus ancien
                    groups.append((size, same))
    return groups


def scan(roots, progress=print):
    """Renvoie la liste des éléments candidats.

    Un élément = {id, category, path, size, files: [chemins], info, keep?}
    """
    now = time.time()
    items = []

    def add(cat, path, size, files, info="", original=None):
        items.append({"id": f"{cat[:3].upper()}{len(items)}", "category": cat, "path": str(path),
                      "size": size, "files": files, "info": info, "original": original,
                      "selected": cat in PRESELECTED})

    # 1. Temp : on regroupe tout en un seul élément.
    tmp = Path(tempfile.gettempdir())
    progress(f"   Analyse de {tmp}...")
    old = [(p, s) for p, s, m in walk(tmp, skip_dirs=False) if now - m > 2 * DAY]
    if old:
        add("temp", tmp, sum(s for _, s in old), [p for p, _ in old], f"{len(old)} fichiers")

    # 2. Caches connus : un élément par dossier de cache.
    for cat, dirs in cache_dirs().items():
        for d in dirs:
            files = list(walk(d, skip_dirs=False))
            if files:
                add(cat, d, sum(s for _, s, _ in files), [p for p, _, _ in files],
                    f"{len(files)} fichiers")

    # 3. Dossiers personnels (hors AppData) : installeurs, doublons, gros fichiers.
    all_files = []
    for root in roots:
        progress(f"   Analyse de {root}... (peut prendre quelques minutes)")
        all_files += list(walk(root))
    progress(f"   {len(all_files)} fichiers examinés.")

    downloads = Path.home() / "Downloads"
    for path, size, mtime in all_files:
        ext = Path(path).suffix.lower()
        age = (now - mtime) / DAY
        # Uniquement à la racine de Téléchargements : un .exe dans un
        # sous-dossier fait partie d'un logiciel portable.
        if Path(path).parent == downloads and ext in INSTALLER_EXT and age > 30:
            add("installeurs", path, size, [path], f"téléchargé il y a {age:.0f} jours")
        elif size >= 500 * MB and age > 180:
            add("gros", path, size, [path], f"non modifié depuis {age:.0f} jours")
        elif ext in ARCHIVE_EXT and size >= 200 * MB and age > 90:
            add("gros", path, size, [path], f"archive/image disque, {age:.0f} jours")

    progress("   Recherche des doublons...")
    already = {i["path"] for i in items}
    for size, same in find_duplicates([f for f in all_files if _personal_file(f[0])]):
        # L'original conservé ne doit être candidat nulle part ailleurs.
        keep = [p for p, _ in same if p not in already]
        if not keep:
            continue
        original = keep[0]
        for path, _ in same:
            if path != original and path not in already:
                add("doublons", path, size, [path], f"copie de {original}", original=original)

    return items
