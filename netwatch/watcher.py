"""Boucle de surveillance : nouveaux appareils, changement de MAC de la box,
commandes Telegram (/appareils, /inconnus, /ok N, /etat, /aide)."""

import datetime
import logging
import socket
import time

from netai.discovery import read_arp_table
from netai.netutils import default_gateway, local_ip

from . import VERSION, blocker
from .nextdns import NextDNS, NextDNSError, normalize
from .config import load_state, save_state
from .freebox import FreeboxError
from .telegram import TelegramError

log = logging.getLogger("netwatch")

HELP = """Commandes NetWatch :
/appareils - appareils connectés en ce moment
/inconnus - appareils pas encore validés
/ok N - valider l'appareil n°N (plus d'alerte)
/ok tout - valider tous les appareils inconnus
/bloquer N - couper Internet à l'appareil n°N (demande confirmation)
/debloquer N - lui rendre l'accès
/bloques - appareils bloqués par NetWatch
/bloquer_site exemple.com - bloquer un site sur tout le réseau
/debloquer_site exemple.com - le débloquer
/sites_bloques - sites bloqués
/etat - état de la surveillance
/aide - cette aide"""


def _fmt_time(ts):
    if not ts:
        return "?"
    return datetime.datetime.fromtimestamp(ts).strftime("%d/%m à %H:%M")


def _label(d):
    name = d.get("name") or d.get("vendor") or "appareil sans nom"
    vendor = f" ({d['vendor']})" if d.get("vendor") and d.get("vendor") != name else ""
    return f"{name}{vendor}"


def new_device_alert(d):
    return (f"🆕 Nouvel appareil sur ton réseau\n\n"
            f"N°{d['id']} : {_label(d)}\n"
            f"IP : {d.get('ip') or '?'}\n"
            f"MAC : {d['mac']}\n"
            f"Première connexion : {_fmt_time(d.get('first_activity'))}\n\n"
            f"Si c'est normal, réponds /ok {d['id']}")


def check_devices(fbx, state, notify):
    """Compare la liste de la box à l'état connu. Renvoie le nombre de nouveaux."""
    hosts = fbx.lan_hosts()
    devices = state["devices"]
    now = time.time()

    if not state["initialized"]:
        # Premier lancement : tout ce qui existe déjà est considéré comme connu,
        # pour ne pas t'inonder de 30 alertes.
        for h in hosts:
            devices[h["mac"]] = {**h, "id": state["next_id"], "status": "connu", "seen": now}
            state["next_id"] += 1
        state["initialized"] = True
        notify(f"✅ NetWatch est activé.\n{len(hosts)} appareils enregistrés comme connus.\n"
               f"Tu seras prévenu à chaque nouvel appareil.\n\n{HELP}")
        return 0

    new = 0
    for h in hosts:
        d = devices.get(h["mac"])
        if d is None:
            d = devices[h["mac"]] = {**h, "id": state["next_id"], "status": "inconnu", "seen": now}
            state["next_id"] += 1
            notify(new_device_alert(d))
            log.info("nouvel appareil %s %s", h["mac"], h["name"])
            new += 1
        else:
            for k in ("name", "vendor", "ip", "active", "last_activity"):
                if h.get(k):
                    d[k] = h[k]
            d["active"] = h["active"]
            d["seen"] = now
    return new


def check_gateway(state, notify):
    """Alerte si l'adresse MAC de la box change (signe classique d'ARP spoofing)."""
    gw = default_gateway()
    if not gw:
        return
    mac = read_arp_table().get(gw)
    if not mac:
        return
    known = state.get("gateway_mac")
    if known is None:
        state["gateway_mac"] = mac
        state["gateway_ip"] = gw
    elif state.get("gateway_ip") == gw and mac != known:
        notify(f"⚠️ ALERTE : l'adresse MAC de ta box a changé !\n"
               f"Box {gw} : {known} -> {mac}\n\n"
               "Si tu n'as pas changé de box, quelqu'un tente peut-être d'intercepter "
               "ton trafic (ARP spoofing). Déconnecte les appareils inconnus et vérifie /inconnus.")
        log.warning("MAC de la passerelle changée : %s -> %s", known, mac)
        state["gateway_mac"] = mac


def _find(devices, num):
    return next((d for d in devices.values() if str(d["id"]) == num), None)


def block_command(cmd, parts, state, ctx):
    if not ctx or not ctx.get("fbx"):
        return "Blocage indisponible."
    fbx, cfg = ctx["fbx"], ctx["cfg"]
    if cmd == "/bloques":
        macs = blocker.blocked(fbx)
        if not macs:
            return "Aucun appareil bloqué par NetWatch."
        by_mac = state["devices"]
        return "Bloqués :\n" + "\n".join(
            f"N°{by_mac[m]['id']} {_label(by_mac[m])}" if m in by_mac else m for m in macs)
    if len(parts) < 2:
        return f"Utilisation : {cmd} N"
    d = _find(state["devices"], parts[1])
    if not d:
        return f"Aucun appareil n°{parts[1]}."
    if cmd == "/debloquer":
        blocker.unblock(fbx, cfg, d["mac"])
        d["blocked"] = False
        return f"✅ {_label(d)} a de nouveau accès à Internet."
    # /bloquer
    if d.get("ip") and d["ip"] == local_ip():
        return "❌ C'est le PC qui fait tourner NetWatch : le bloquer te couperait de ce bot."
    if len(parts) < 3 or parts[2].lower() != "oui":
        return (f"⚠️ Tu vas couper Internet à N°{d['id']} {_label(d)} ({d.get('ip') or '?'}).\n"
                f"Confirme avec : /bloquer {d['id']} oui")
    blocker.block(fbx, cfg, d["mac"])
    d["blocked"] = True
    return (f"⛔ {_label(d)} n'a plus accès à Internet.\n"
            f"Pour annuler : /debloquer {d['id']}\n"
            "(Un téléphone peut revenir avec une nouvelle adresse MAC aléatoire : "
            "tu recevras alors une alerte « nouvel appareil ».)")


def site_command(cmd, parts, ctx):
    cfg = (ctx or {}).get("cfg") or {}
    if not cfg.get("nextdns_key"):
        return "Blocage de sites pas configuré : lance 'python -m netwatch setup-nextdns' sur le PC."
    nd = NextDNS(cfg["nextdns_key"], cfg["nextdns_profile"], cfg.get("nextdns_api", "https://api.nextdns.io"),
                 cfg.get("nextdns_test", "https://test.nextdns.io"))
    if cmd == "/sites_bloques":
        sites = nd.denylist()
        return ("Sites bloqués :\n" + "\n".join(f"⛔ {d}" for d in sites)) if sites else "Aucun site bloqué."
    if len(parts) < 2:
        return f"Utilisation : {cmd} exemple.com"
    domain = normalize(parts[1])
    if cmd == "/debloquer_site":
        nd.unblock(domain)
        return f"✅ {domain} est de nouveau accessible (quelques minutes peuvent être nécessaires : cache DNS)."
    nd.block(domain)
    msg = f"⛔ {domain} et ses sous-domaines sont bloqués.\nPour annuler : /debloquer_site {domain}"
    used = nd.in_use()
    if used is False:
        msg += ("\n\n⚠️ Ce PC n'utilise pas NextDNS : le blocage n'aura d'effet que lorsque la Freebox "
                "annoncera les DNS NextDNS (réglages DHCP).")
    return msg


def handle_command(text, state, ctx=None):
    """Traite une commande Telegram et renvoie la réponse."""
    devices = state["devices"]
    parts = text.split()
    cmd = parts[0].lower().split("@")[0] if parts else ""

    if cmd in ("/start", "/aide", "/help"):
        return HELP
    if cmd == "/appareils":
        active = sorted((d for d in devices.values() if d.get("active")), key=lambda d: d["id"])
        if not active:
            return "Aucun appareil actif."
        lines = [f"{'❓' if d['status'] == 'inconnu' else '✅'} N°{d['id']} {_label(d)} - {d.get('ip') or '?'}"
                 for d in active]
        return f"{len(active)} appareils connectés :\n" + "\n".join(lines)
    if cmd == "/inconnus":
        unk = sorted((d for d in devices.values() if d["status"] == "inconnu"), key=lambda d: d["id"])
        if not unk:
            return "Aucun appareil inconnu. 👍"
        return "Appareils non validés :\n" + "\n".join(
            f"N°{d['id']} {_label(d)} - {d.get('ip') or '?'} - {d['mac']}" for d in unk)
    if cmd == "/ok":
        if len(parts) < 2:
            return "Utilisation : /ok N  (ou /ok tout)"
        if parts[1].lower() == "tout":
            n = 0
            for d in devices.values():
                if d["status"] == "inconnu":
                    d["status"], n = "connu", n + 1
            return f"{n} appareil(s) validé(s)."
        for d in devices.values():
            if str(d["id"]) == parts[1]:
                d["status"] = "connu"
                return f"✅ {_label(d)} est validé."
        return f"Aucun appareil n°{parts[1]}."
    if cmd in ("/bloquer_site", "/debloquer_site", "/sites_bloques"):
        try:
            return site_command(cmd, parts, ctx)
        except NextDNSError as e:
            return f"❌ {e}"
    if cmd in ("/bloquer", "/debloquer", "/bloques"):
        try:
            return block_command(cmd, parts, state, ctx)
        except (blocker.BlockError, FreeboxError) as e:
            extra = (f"\nIl manque la permission « {e.missing_right} » : à cocher par tes parents dans "
                     "Freebox OS > Paramètres > Gestion des accès > Applications."
                     if getattr(e, "missing_right", None) else "")
            return f"❌ {e}{extra}"
    if cmd == "/etat":
        unk = sum(1 for d in devices.values() if d["status"] == "inconnu")
        act = sum(1 for d in devices.values() if d.get("active"))
        return (f"NetWatch {VERSION} actif sur {socket.gethostname()}.\n"
                f"Dernière vérification : {_fmt_time(state.get('last_check'))}\n"
                f"{len(devices)} appareils connus de la box, {act} actifs, {unk} non validés.")
    return "Commande inconnue. /aide pour la liste."


def process_commands(tg, state, ctx=None):
    msgs, state["tg_offset"] = tg.updates(state["tg_offset"])
    for m in msgs:
        # Sécurité : on n'obéit qu'à TON compte Telegram.
        if str(m["chat_id"]) != str(tg.chat_id):
            log.warning("commande ignorée d'un chat inconnu : %s", m["chat_id"])
            continue
        tg.send(handle_command(m["text"], state, ctx))


def heartbeat(**info):
    """Carte d'identité de l'instance en cours (lue par 'status' et 'stop')."""
    import json
    import os
    from .config import config_dir
    path = config_dir() / "heartbeat.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    data.update(info, pid=os.getpid(), version=VERSION)
    path.write_text(json.dumps(data), encoding="utf-8")


def run(fbx, tg, interval=120, once=False, cfg=None):
    state = load_state()
    heartbeat(started=time.time(), last_error=None)
    ctx = {"fbx": fbx, "cfg": cfg or {}}
    failures = 0

    def notify(text):
        try:
            tg.send(text)
        except TelegramError as e:
            log.error("envoi Telegram impossible : %s", e)
            heartbeat(last_error=f"Telegram : {e}")

    while True:
        try:
            if not state.get("announced") == VERSION and state["initialized"]:
                notify(f"🔄 NetWatch {VERSION} démarré. /aide pour les commandes.")
                state["announced"] = VERSION
            check_devices(fbx, state, notify)
            check_gateway(state, notify)
            state["last_check"] = time.time()
            failures = 0
            heartbeat(last_check=state["last_check"], last_error=None)
        except FreeboxError as e:
            failures += 1
            log.error("Freebox : %s", e)
            heartbeat(last_error=f"Freebox : {e}")
            if e.missing_right:
                notify(f"NetWatch : il manque la permission « {e.missing_right} ». Active-la dans "
                       "Freebox OS > Paramètres de la Freebox > Gestion des accès > Applications.")
            elif failures == 1:
                log.info("box injoignable (PC hors de chez toi ?) : nouvel essai plus tard")
        save_state(state)
        if once:
            try:
                process_commands(tg, state, ctx)
            except TelegramError as e:
                log.error("Telegram : %s", e)
            save_state(state)
            return state

        # Entre deux vérifications : on répond aux commandes toutes les 5 s.
        end = time.time() + interval
        while time.time() < end:
            try:
                process_commands(tg, state, ctx)
                save_state(state)
            except TelegramError as e:
                log.error("Telegram : %s", e)
            time.sleep(5)
