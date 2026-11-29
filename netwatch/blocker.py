"""Blocage d'appareils via les Profils de la Freebox (contrôle d'accès).

Principe : un profil dédié « NetWatch - Bloqués » dont l'accès Internet est
forcé à « refusé ». Bloquer un appareil = ajouter sa MAC à ce profil ;
débloquer = l'en retirer. Les profils créés par tes parents ne sont jamais
modifiés.
"""

import json

from .config import config_dir, save_config
from .freebox import FreeboxError

PROFILE_NAME = "NetWatch - Bloqués"
REQUIRED_KEYS = {"profile_id", "macs", "override", "override_mode"}


class BlockError(RuntimeError):
    pass


def check(fbx, cfg):
    """Lecture seule : vérifie que l'API de la box a la forme attendue.
    Active le blocage dans la config si tout est conforme. Renvoie un rapport."""
    lines = []
    profiles = fbx.profiles()
    controls = fbx.network_controls()
    (config_dir() / "freebox_profils.json").write_text(
        json.dumps({"profiles": profiles, "network_control": controls}, ensure_ascii=False, indent=2),
        encoding="utf-8")
    lines.append(f"{len(profiles)} profil(s) sur la box : " + ", ".join(p.get("name", "?") for p in profiles))
    keys = set().union(*(c.keys() for c in controls)) if controls else set()
    lines.append(f"Champs du contrôle d'accès : {', '.join(sorted(keys)) or '(aucun profil)'}")
    if not controls:
        # Aucun profil : on ne peut pas vérifier la forme, on crée le nôtre pour voir.
        lines.append("Aucun profil existant : création du profil NetWatch pour vérifier...")
        _ensure_profile(fbx)
        controls = fbx.network_controls()
        keys = set().union(*(c.keys() for c in controls)) if controls else set()
    missing = REQUIRED_KEYS - keys
    if missing:
        cfg["blocking_enabled"] = False
        lines.append(f"❌ Champs manquants : {', '.join(sorted(missing))}. Blocage NON activé.")
        lines.append(f"Envoie à Claude le fichier {config_dir() / 'freebox_profils.json'} pour adapter l'outil.")
    else:
        cfg["blocking_enabled"] = True
        lines.append("✅ L'API répond comme prévu : blocage activé (/bloquer N sur Telegram).")
    save_config(cfg)
    return "\n".join(lines)


def _ensure_profile(fbx):
    for p in fbx.profiles():
        if p.get("name") == PROFILE_NAME:
            return p["id"]
    return fbx.create_profile(PROFILE_NAME)["id"]


def _owner_of(fbx, mac, own_id):
    """Nom du profil (autre que le nôtre) qui contient déjà cette MAC, ou None."""
    names = {p["id"]: p.get("name", "?") for p in fbx.profiles()}
    for c in fbx.network_controls():
        if c.get("profile_id") != own_id and mac.upper() in (m.upper() for m in c.get("macs") or []):
            return names.get(c.get("profile_id"), "?")
    return None


def block(fbx, cfg, mac):
    if not cfg.get("blocking_enabled"):
        raise BlockError("Blocage pas encore activé : lance 'python -m netwatch check-blocage' sur le PC.")
    mac = mac.upper()
    pid = _ensure_profile(fbx)
    other = _owner_of(fbx, mac, pid)
    if other:
        raise BlockError(f"Cet appareil est déjà dans le profil « {other} » créé sur la box. "
                         "Je n'y touche pas : c'est un réglage de tes parents.")
    nc = fbx.network_control(pid)
    macs = [m.upper() for m in nc.get("macs") or []]
    if mac not in macs:
        macs.append(mac)
    nc.update(macs=macs, override=True, override_mode="denied", override_until=0)
    fbx.set_network_control(pid, nc)
    # Vérification : on relit la box.
    after = fbx.network_control(pid)
    if mac not in (m.upper() for m in after.get("macs") or []) or after.get("override_mode") != "denied":
        raise BlockError("La box n'a pas appliqué le blocage comme prévu. Rien n'est garanti : vérifie "
                         "dans Freebox OS > Profils.")


def unblock(fbx, cfg, mac):
    mac = mac.upper()
    pid = _ensure_profile(fbx)
    nc = fbx.network_control(pid)
    macs = [m.upper() for m in nc.get("macs") or []]
    if mac not in macs:
        raise BlockError("Cet appareil n'est pas bloqué par NetWatch.")
    nc["macs"] = [m for m in macs if m != mac]
    fbx.set_network_control(pid, nc)
    after = fbx.network_control(pid)
    if mac in (m.upper() for m in after.get("macs") or []):
        raise BlockError("La box n'a pas retiré l'appareil. Vérifie dans Freebox OS > Profils.")


def blocked(fbx):
    for p in fbx.profiles():
        if p.get("name") == PROFILE_NAME:
            return [m.upper() for m in fbx.network_control(p["id"]).get("macs") or []]
    return []
