"""Garde-fous : ce que l'outil n'a JAMAIS le droit de toucher."""

import os
import stat
from pathlib import Path

# Tout chemin contenant un de ces mots (insensible à la casse) est ignoré.
PROTECTED_WORDS = ("kali", "photo", "takeout", "vscode", "vs code")

# Disques de machines virtuelles / WSL : jamais touchés, même hors Kali.
PROTECTED_EXTENSIONS = {".vhd", ".vhdx", ".vdi", ".vmdk", ".qcow2", ".ova",
                        ".ovf", ".nvram", ".vmx", ".vbox", ".avhdx"}

# Vidéos : jamais supprimées, sans aucune exception (même dans Temp/caches).
VIDEO_EXTENSIONS = {
    ".mp4", ".m4v", ".mkv", ".avi", ".mov", ".qt", ".wmv", ".asf", ".flv",
    ".f4v", ".webm", ".mpg", ".mpeg", ".mpe", ".m1v", ".m2v", ".mp2", ".mpv",
    ".ts", ".mts", ".m2ts", ".tp", ".trp", ".vob", ".ifo", ".3gp", ".3g2",
    ".ogv", ".ogm", ".rm", ".rmvb", ".divx", ".xvid", ".dv", ".mxf", ".h264",
    ".h265", ".hevc", ".264", ".265", ".av1", ".y4m", ".wtv", ".dvr-ms",
    ".braw", ".r3d", ".insv", ".lrv", ".amv", ".bik", ".nsv", ".swf",
}
# Photos et images : jamais supprimées non plus, sans aucune exception.
PHOTO_EXTENSIONS = {
    ".jpg", ".jpeg", ".jpe", ".jfif", ".png", ".gif", ".bmp", ".tif", ".tiff",
    ".webp", ".heic", ".heif", ".avif", ".jxl", ".psd", ".xcf",
    # formats RAW d'appareils photo
    ".dng", ".cr2", ".cr3", ".crw", ".nef", ".nrw", ".arw", ".srf", ".sr2",
    ".raf", ".orf", ".rw2", ".pef", ".srw", ".x3f", ".3fr", ".erf", ".kdc",
    ".mrw", ".raw", ".rwl", ".iiq",
}
MEDIA_EXTENSIONS = VIDEO_EXTENSIONS | PHOTO_EXTENSIONS
PROTECTED_EXTENSIONS |= MEDIA_EXTENSIONS

# Noms de dossiers jamais parcourus.
SKIP_DIR_NAMES = {
    "windows", "program files", "program files (x86)", "programdata",
    "$recycle.bin", "system volume information", "recovery", "boot",
    "appdata",            # parcouru uniquement via les caches connus (scan.py)
    ".git", ".ssh", ".gnupg", "onedrive", "virtualbox vms",
    "vmware", "docker", ".docker", ".wsl", "wsl", "trash", ".trash",
}

# Fichiers système qu'il ne faut jamais supprimer à la main.
SKIP_FILE_NAMES = {"pagefile.sys", "hiberfil.sys", "swapfile.sys",
                   "ntuser.dat", "desktop.ini", "thumbs.db"}

_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def is_protected(path):
    """True si le chemin ne doit jamais être proposé à la suppression."""
    p = str(path).lower()
    if any(w in p for w in PROTECTED_WORDS):
        return True
    if p.startswith(("\\\\wsl$", "\\\\wsl.localhost")):
        return True
    name = os.path.basename(p)
    if name in SKIP_FILE_NAMES:
        return True
    return Path(p).suffix in PROTECTED_EXTENSIONS


def skip_dir(entry):
    """True si on ne doit pas descendre dans ce dossier."""
    if entry.name.lower() in SKIP_DIR_NAMES or is_protected(entry.path):
        return True
    try:
        st = entry.stat(follow_symlinks=False)
    except OSError:
        return True
    # Jonctions Windows ("Application Data", "Mes documents"...) et liens
    # symboliques : on ne les suit pas (boucles infinies, sortie de la zone).
    if entry.is_symlink() or getattr(st, "st_file_attributes", 0) & _REPARSE:
        return True
    return False
