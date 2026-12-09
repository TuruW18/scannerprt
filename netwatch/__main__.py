"""NetWatch : surveillance du réseau via la Freebox, alertes sur Telegram.

    python -m netwatch setup-freebox    autoriser NetWatch sur la box (une fois)
    python -m netwatch setup-telegram   relier ton bot Telegram (une fois)
    python -m netwatch run              surveiller en continu
    python -m netwatch once             une seule vérification
    python -m netwatch install          lancer automatiquement au démarrage du PC
    python -m netwatch restart          relancer (à faire après chaque mise à jour)
    python -m netwatch uninstall        retirer du démarrage et arrêter
    python -m netwatch setup-nextdns    relier NextDNS (blocage de sites, /bloquer_site)
    python -m netwatch nextdns-info     afficher les adresses DNS à mettre dans la box (et lier l'IP)
    python -m netwatch check-blocage    vérifier (sans rien modifier) que le blocage est possible
    python -m netwatch stop             arrêter la surveillance
    python -m netwatch status           voir si NetWatch tourne, sa version et ses erreurs
"""

import getpass
import logging
import logging.handlers
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

from .config import config_dir, load_config, load_state, save_config
from .freebox import Freebox, FreeboxError
from .nextdns import NextDNSError
from .telegram import Telegram, TelegramError
from . import blocker, watcher

REPO = Path(__file__).resolve().parent.parent
LOCK_PORT = 47811


def setup_logging(console=True):
    handlers = [logging.handlers.RotatingFileHandler(config_dir() / "netwatch.log",
                                                     maxBytes=1_000_000, backupCount=2, encoding="utf-8")]
    if console and sys.stdout:
        handlers.append(logging.StreamHandler(sys.stdout))
    logging.basicConfig(level=logging.INFO, handlers=handlers,
                        format="%(asctime)s %(levelname)s %(message)s")


def setup_freebox(cfg):
    fbx = Freebox(cfg["freebox_url"])
    print(f"Connexion à {cfg['freebox_url']}...")
    token = fbx.authorize()
    cfg["freebox_app_token"] = token
    save_config(cfg)
    fbx.login()
    hosts = fbx.lan_hosts()
    print(f"✅ Autorisé ! La box connaît {len(hosts)} appareils.")


def setup_telegram(cfg):
    print("1. Sur Telegram, ouvre @BotFather, envoie /newbot et suis les étapes.")
    print("2. Copie le token qu'il te donne (de la forme 123456:ABC-...).")
    token = getpass.getpass("Colle le token ici (il ne s'affiche pas) : ").strip()
    tg = Telegram(token, api=cfg["telegram_api"])
    bot = tg.me()
    print(f"\n3. Ouvre ton bot @{bot['username']} sur Telegram et envoie-lui /start")
    print("   (j'attends ton message, 3 minutes maximum)...")
    offset, deadline = 0, time.time() + 180
    while time.time() < deadline:
        msgs, offset = tg.updates(offset)
        if msgs:
            tg.chat_id = msgs[0]["chat_id"]
            break
        time.sleep(2)
    else:
        sys.exit("Aucun message reçu. Relance la commande.")
    tg.send("👋 NetWatch est relié à ce chat. Seuls les messages de ce chat seront obéis.")
    cfg.update(telegram_token=token, telegram_chat_id=tg.chat_id)
    save_config(cfg)
    state = load_state()
    state["tg_offset"] = offset
    from .config import save_state
    save_state(state)
    print("✅ Telegram configuré : tu as dû recevoir un message de test.")


def setup_nextdns(cfg):
    from .nextdns import NextDNS
    print("1. Sur nextdns.io, onglet « Configuration » : copie l'ID (6 caractères, ex. abc123).")
    profile = input("ID de configuration : ").strip()
    print("2. Sur nextdns.io, menu « Mon compte » (Account) : copie la clé API.")
    key = getpass.getpass("Clé API (elle ne s'affiche pas) : ").strip()
    nd = NextDNS(key, profile, os.environ.get("NETWATCH_NEXTDNS_API", "https://api.nextdns.io"),
                 os.environ.get("NETWATCH_NEXTDNS_TEST", "https://test.nextdns.io"))
    sites = nd.denylist()  # lecture seule : vérifie clé + profil
    cfg.update(nextdns_key=key, nextdns_profile=profile, nextdns_api=nd.api, nextdns_test=nd.test_url)
    save_config(cfg)
    print(f"✅ NextDNS relié ({len(sites)} site(s) déjà bloqué(s)).")
    used = nd.in_use()
    if used is False:
        print("⚠️ Ce PC n'utilise pas encore NextDNS : il faut mettre ses DNS dans la Freebox (DHCP).")
    elif used:
        print("✅ Ce PC passe bien par NextDNS.")
    print("Relance NetWatch pour activer les commandes : python -m netwatch restart")


def nextdns_info(cfg):
    import json
    from .nextdns import NextDNS
    if not cfg.get("nextdns_key"):
        sys.exit("Lance d'abord : python -m netwatch setup-nextdns")
    nd = NextDNS(cfg["nextdns_key"], cfg["nextdns_profile"], cfg.get("nextdns_api", "https://api.nextdns.io"),
                 cfg.get("nextdns_test", "https://test.nextdns.io"))
    info = nd.setup_info()
    linked = info.get("linkedIp") or {}
    ipv4 = info.get("ipv4") or linked.get("servers") or []
    ipv6 = info.get("ipv6") or []
    if not ipv4 and not ipv6:
        print("Format inattendu. Copie ceci à Claude :")
        print(json.dumps(info, indent=2)[:1500])
        return
    print("=== Adresses à mettre dans la Freebox (DHCP > Serveurs DNS) ===")
    for i, a in enumerate(ipv4, 1):
        print(f"  DNS {i} : {a}")
    if ipv6:
        print("\n(Adresses IPv6, pour la configuration IPv6 de la box si elle a un champ DNS :)")
        for a in ipv6:
            print(f"  {a}")
    token = linked.get("updateToken")
    if token:
        print(f"\nLiaison de ton IP publique à NextDNS... {nd.link_ip(token)}")
    elif linked.get("ip"):
        print(f"\nIP liée : {linked['ip']}")
    if ipv4:
        print(f"\nTest direct (doit répondre 0.0.0.0 pour un site bloqué) :")
        print(f"  nslookup pornhub.com {ipv4[0]}")


def clients(cfg):
    missing = [k for k in ("freebox_app_token", "telegram_token", "telegram_chat_id") if not cfg.get(k)]
    if missing:
        sys.exit("Configuration incomplète. Lance d'abord : python -m netwatch setup-freebox "
                 "puis python -m netwatch setup-telegram")
    return (Freebox(cfg["freebox_url"], cfg["freebox_app_token"]),
            Telegram(cfg["telegram_token"], cfg["telegram_chat_id"], cfg["telegram_api"]))


def single_instance():
    """Empêche deux surveillances en parallèle (démarrage auto + lancement manuel)."""
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", LOCK_PORT))
    except OSError:
        return None
    return s


def startup_dir():
    return Path(os.environ["APPDATA"]) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"


def read_heartbeat():
    import json
    try:
        return json.loads((config_dir() / "heartbeat.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def is_running():
    lock = single_instance()
    if lock:
        lock.close()
        return False
    return True


def stop_running():
    """Arrête l'instance NetWatch en arrière-plan. Renvoie le nombre de processus arrêtés."""
    n = 0
    pid = read_heartbeat().get("pid")
    if pid and is_running():
        if os.name == "nt":
            r = subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True, text=True)
            n += r.returncode == 0
        else:
            try:
                os.kill(pid, 15)
                n += 1
            except OSError:
                pass
    if os.name == "nt" and is_running():
        # Plan B (ancienne version sans carte d'identité) : on cherche notre lanceur.
        # Commande encodée en base64 : aucun problème de guillemets.
        import base64
        ps = ("Get-CimInstance Win32_Process | Where-Object { "
              "($_.Name -eq 'pythonw.exe' -or $_.Name -eq 'python.exe') -and "
              "($_.CommandLine -like '*launcher.pyw*' -or $_.CommandLine -like '*netwatch run*') } | "
              "ForEach-Object { Stop-Process -Id $_.ProcessId -Force; $_.ProcessId }")
        enc = base64.b64encode(ps.encode("utf-16-le")).decode()
        out = subprocess.run(["powershell", "-NoProfile", "-EncodedCommand", enc],
                             capture_output=True, text=True)
        n += len([x for x in out.stdout.split() if x.isdigit()])
    if os.name == "nt" and is_running():
        # Plan C : le processus qui tient le port de verrouillage de NetWatch.
        # On ne l'arrête que si c'est bien Python.
        import base64
        ps = (f"Get-NetTCPConnection -LocalPort {LOCK_PORT} -ErrorAction SilentlyContinue | "
              "Select-Object -ExpandProperty OwningProcess -Unique | ForEach-Object { "
              "$p = Get-Process -Id $_ -ErrorAction SilentlyContinue; "
              "if ($p -and $p.ProcessName -match '^pythonw?$') { "
              "try { Stop-Process -Id $_ -Force -ErrorAction Stop; \"OK $_\" } "
              "catch { \"REFUS $_\" } } elseif ($p) { \"AUTRE $($p.ProcessName) $_\" } }")
        enc = base64.b64encode(ps.encode("utf-16-le")).decode()
        out = subprocess.run(["powershell", "-NoProfile", "-EncodedCommand", enc],
                             capture_output=True, text=True).stdout
        for line in out.splitlines():
            if line.startswith("OK"):
                n += 1
            elif line.startswith("REFUS"):
                print(f"⚠️ Le processus NetWatch ({line.split()[1]}) tourne avec les droits administrateur : "
                      "relance cette commande dans un PowerShell ouvert en administrateur.")
            elif line.startswith("AUTRE"):
                _, name, pid2 = line.split(maxsplit=2)
                print(f"⚠️ Le port {LOCK_PORT} de NetWatch est occupé par un autre programme : {name} "
                      f"(processus {pid2}). Je n'y touche pas.")
    for _ in range(20):  # attendre la libération du verrou
        if not is_running():
            break
        time.sleep(0.5)
    return n


def is_admin():
    if os.name != "nt":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def install():
    if os.name != "nt":
        sys.exit("Le démarrage automatique est prévu pour Windows.")
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    if not pythonw.exists():
        pythonw = Path(sys.executable)
    launcher = config_dir() / "launcher.pyw"
    launcher.write_text(
        "import os, sys\n"
        f"sys.path.insert(0, {str(REPO)!r})\n"
        f"os.chdir({str(REPO)!r})\n"
        "try:\n"
        "    from netwatch.__main__ import main\n"
        "    main(['run', '--quiet'])\n"
        "except BaseException:\n"
        "    import traceback, datetime\n"
        f"    with open({str(config_dir() / 'crash.log')!r}, 'a', encoding='utf-8') as f:\n"
        "        f.write(f'--- {datetime.datetime.now()}\\n' + traceback.format_exc())\n"
        "    raise\n", encoding="utf-8")
    vbs = startup_dir() / "netwatch.vbs"
    # Le .vbs lance Python sans aucune fenêtre au démarrage de Windows.
    vbs.write_text(f'CreateObject("WScript.Shell").Run """{pythonw}"" ""{launcher}""", 0, False\n',
                   encoding="utf-8")
    if is_admin():
        print("⚠️ Tu es dans un PowerShell ADMINISTRATEUR : NetWatch tournerait avec tous les droits")
        print("   et une fenêtre normale ne pourrait plus l'arrêter. Relance cette commande dans un")
        print("   PowerShell normal (après avoir fait 'python -m netwatch stop' ici si besoin).")
        sys.exit(1)
    if stop_running():
        print("Ancienne instance arrêtée.")
    if is_running():
        sys.exit("❌ Impossible d'arrêter l'ancienne instance. Gestionnaire des tâches > Détails > "
                 "pythonw.exe > Fin de tâche, puis relance la commande.")
    subprocess.Popen([str(pythonw), str(launcher)], creationflags=0x00000008)  # DETACHED_PROCESS
    for _ in range(20):  # vérifier que la nouvelle instance démarre vraiment
        time.sleep(0.5)
        if is_running():
            break
    else:
        crash = config_dir() / "crash.log"
        sys.exit("❌ NetWatch ne démarre pas. Lance 'python -m netwatch run' pour voir l'erreur"
                 + (f", ou regarde {crash}" if crash.exists() else "") + ".")
    print(f"✅ NetWatch démarrera avec Windows ({vbs}) et tourne déjà en arrière-plan.")
    print(f"   Journal : {config_dir() / 'netwatch.log'}")


def uninstall():
    vbs = startup_dir() / "netwatch.vbs"
    if vbs.exists():
        vbs.unlink()
        print("Retiré du démarrage.")
    else:
        print("NetWatch n'était pas au démarrage.")
    # On arrête aussi l'instance en cours : « uninstall » = arrêt définitif.
    if stop_running():
        print("Instance en cours arrêtée.")
    if is_running():
        print("⚠️ NetWatch tourne encore : Gestionnaire des tâches > Détails > pythonw.exe > Fin de tâche.")
    else:
        print("✅ NetWatch est arrêté et ne se relancera plus au démarrage de Windows.")
        print("   (Pour le remettre : python -m netwatch install)")


def main(argv=None):
    if sys.stdout and hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    argv = sys.argv[1:] if argv is None else argv
    cmd = argv[0] if argv else ""
    cfg = load_config()
    try:
        if cmd == "setup-freebox":
            setup_freebox(cfg)
        elif cmd == "setup-telegram":
            setup_telegram(cfg)
        elif cmd in ("run", "once"):
            setup_logging(console="--quiet" not in argv)
            lock = single_instance()
            if lock is None:
                hb = read_heartbeat()
                msg = (f"NetWatch tourne déjà sur ce PC (processus {hb.get('pid', '?')}, "
                       f"version {hb.get('version', 'ancienne')}). Pour le relancer : python -m netwatch restart")
                logging.getLogger("netwatch").info(msg)
                print(msg)
                return
            fbx, tg = clients(cfg)
            logging.getLogger("netwatch").info("démarrage (%s)", cmd)
            watcher.run(fbx, tg, cfg["interval"], once=(cmd == "once"), cfg=cfg)
        elif cmd == "setup-nextdns":
            setup_nextdns(cfg)
        elif cmd == "nextdns-info":
            nextdns_info(cfg)
        elif cmd == "check-blocage":
            fbx, _ = clients(cfg)
            print(blocker.check(fbx, cfg))
        elif cmd == "install":
            clients(cfg)
            install()
        elif cmd == "uninstall":
            uninstall()
            n = stop_running()
            print(f"{n} instance(s) arrêtée(s)." if n else "Aucune instance en cours.")
        elif cmd == "restart":
            clients(cfg)
            install()
        elif cmd == "stop":
            n = stop_running()
            if n and not is_running():
                print(f"✅ {n} instance(s) arrêtée(s).")
            elif not is_running():
                print("Aucune instance en cours.")
            else:
                print("❌ Impossible de l'arrêter. Essaie dans un PowerShell administrateur, ou "
                      "Gestionnaire des tâches > Détails > pythonw.exe > Fin de tâche.")
        elif cmd == "status":
            import datetime
            hb = read_heartbeat()
            if is_running():
                last = hb.get("last_check")
                print(f"▶ NetWatch TOURNE : version {hb.get('version', 'ancienne (sans carte d identité)')}, "
                      f"processus {hb.get('pid', '?')}")
                print(f"  Dernière vérification : "
                      f"{datetime.datetime.fromtimestamp(last).strftime('%d/%m %H:%M:%S') if last else '?'}")
                if hb.get("last_error"):
                    print(f"  Dernière erreur : {hb['last_error']}")
            else:
                print("■ NetWatch est ARRÊTÉ.")
            crash = config_dir() / "crash.log"
            if crash.exists():
                print(f"  Des plantages sont enregistrés dans {crash}")
            print(f"Dossier de config : {config_dir()}")
            print(f"Freebox : {cfg['freebox_url']} - {'autorisé' if cfg.get('freebox_app_token') else 'NON configuré'}")
            print(f"Telegram : {'configuré' if cfg.get('telegram_chat_id') else 'NON configuré'}")
            st = load_state()
            print(f"{len(st['devices'])} appareils connus, "
                  f"{sum(1 for d in st['devices'].values() if d['status'] == 'inconnu')} non validés.")
        else:
            print(__doc__)
    except (FreeboxError, TelegramError, NextDNSError) as e:
        if getattr(e, "missing_right", None):
            sys.exit(f"Erreur : {e}\nIl manque la permission « {e.missing_right} ». Tes parents doivent la "
                     "cocher dans Freebox OS > Paramètres de la Freebox > Gestion des accès > "
                     "Applications > NetWatch, puis relance la commande.")
        sys.exit(f"Erreur : {e}")


if __name__ == "__main__":
    main()
