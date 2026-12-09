# scannerprt
Un scanner multithreadé en C++ qui scanne les 65535 ports en moins de 30 secondes, je travaille sur une version plus intelligente du scanner pour le moment, je mettrai une autre version future sur ce repos.

Ce scanner de ports en C++ pour Windows (WinSock2) est conçu pour la vitesse. Il peut analyser 65 535 ports en moins de 30 secondes grâce à une architecture multithreadée optimisée.

Le programme utilise un système de threads simultanés (1000 threads) pour tester plusieurs ports en même temps. Cela évite d'attendre la réponse d'un port avant de passer au suivant.

Pour garantir une vitesse maximale, les sockets sont configurés en mode non-bloquant avec FIONBIO. Cela permet de ne pas rester figé sur les ports qui ne répondent pas.

La gestion du temps est assurée par la fonction select. Elle permet de définir un timeout manuel très court (200ms) pour chaque tentative de connexion, ce qui accélère drastiquement le scan global.

L'affichage est sécurisé par un mutex. Cela empêche les différents threads de mélanger leurs textes dans la console, garantissant une lecture claire des ports ouverts.

Une version plus intelligente est en cours de développement pour intégrer le Banner Grabbing afin d'identifier les services derrière chaque port détecté.

---

# netai : analyse IA du réseau local (100 % gratuite et locale)

`netai` découvre tous les appareils de ton réseau local, scanne leurs ports, récupère les bannières, détecte les problèmes de sécurité avec un moteur de règles, puis laisse un modèle d'IA **local** (Ollama) enquêter et rédiger un rapport en français. Aucune donnée ne sort de ta machine, aucun token payé.

## Installation

1. Python 3.9+ (aucune dépendance externe).
2. [Ollama](https://ollama.com) + un modèle local (pas un modèle `:cloud`) :
   ```
   ollama pull qwen3.5:4b
   ```

## Utilisation

Depuis le dossier du repo :
```
python -m netai                              # réseau détecté automatiquement
python -m netai --subnet 192.168.1.0/24      # réseau précis
python -m netai --model gemma4:12b           # autre modèle
python -m netai --no-ai                      # sans IA (moteur de règles seul)
```
Le rapport (`.md`) et les données brutes (`.json`) sont écrits dans `rapports/`.

## Fonctionnement

1. **Découverte** : ping + sondes TCP + table ARP (trouve aussi les appareils qui bloquent le ping), MAC, constructeur, nom DNS.
2. **Scan** : ~85 ports courants par appareil + banner grabbing (SSH, HTTP, TLS...).
3. **Moteur de règles** : services dangereux (Telnet, Redis, ADB, Docker...), versions vulnérables connues, type d'appareil deviné, score de risque.
4. **Agent IA** : le modèle lit le résumé et peut appeler des outils (scan des 65535 ports d'un appareil suspect, bannière d'un port), puis rédige le rapport.

Les ports d'impression brute (515, 9100-9107) ne sont **jamais** scannés : une imprimante imprime tout ce qu'on lui envoie. Les imprimantes sont reconnues via IPP (631), leur nom ou leur interface web.

Garde-fous : seuls les réseaux privés (max /20) sont acceptés, l'IA ne peut viser que des IP du réseau scanné, son nombre d'actions est limité et elle n'a accès à aucune action offensive.

⚠️ Ne scanne que ton propre réseau ou un réseau pour lequel tu as une autorisation explicite.

---

# diskai : ménage du disque assisté par IA

Trouve les fichiers inutiles (temporaires, caches de navigateurs et de dev, rapports de plantage, vieux installeurs, doublons, gros fichiers oubliés) et propose de les supprimer. **Tout part à la Corbeille, après confirmation** : rien n'est supprimé définitivement.

**Jamais touchés, sans exception** : tout ce qui contient « kali » dans son chemin, VS Code, **toutes les vidéos** (mp4, mkv, avi, mov…) et **toutes les photos/images** (jpg, png, heic, RAW…), même dans Temp, les disques de machines virtuelles/WSL (vhdx, vdi, vmdk…), les dossiers système (Windows, Program Files, ProgramData), `.ssh`, `.git`, OneDrive.

```
pip install send2trash                 # nécessaire pour supprimer (vers la Corbeille)
python -m diskai                       # rapport seulement, rien n'est supprimé
python -m diskai --clean               # ménage interactif, avec avis de l'IA locale (Ollama)
python -m diskai --roots C:\Users\moi D:\    # analyser d'autres disques/dossiers
```

## Laisser Claude décider

```
python -m diskai --export                       # crée rapports/pour_claude_XXXX.txt
# envoie ce fichier à Claude, il te renvoie un decisions.json
python -m diskai --apply decisions.json         # affiche la liste, demande confirmation, Corbeille
```
Seule une liste (chemins, tailles, âges) est envoyée, jamais le contenu des fichiers. Avant d'appliquer, chaque fichier est revérifié : s'il a été modifié depuis le scan, il est ignoré.

## Supprimer le dossier d'un logiciel

```
python -m diskai.remove "C:\Users\moi\Downloads\un_logiciel" "C:\Users\moi\AutreDossier"
```
Les photos et vidéos trouvées dans ces dossiers sont d'abord **déplacées** dans `Documents\Medias_sauvegardes\`, puis le reste part à la Corbeille après confirmation. Les dossiers système, Kali, VS Code et le dossier utilisateur sont refusés.

## Lister ses téléchargements

```
python -m diskai.downloads              # Téléchargements, du plus gros au plus petit
python -m diskai.downloads --partout    # + fichiers téléchargés rangés ailleurs (Windows)
python -m diskai.downloads --top 100    # nombre de lignes affichées
```
Lecture seule. Affiche le classement, les totaux par dossier et par type, le site d'origine quand Windows l'a noté (« Mark of the Web »), et écrit la liste complète dans un CSV qui s'ouvre dans Excel.

## Voir où part l'espace disque

```
python -m diskai.usage            # carte du disque C:, dossiers de plus de 1 Go
python -m diskai.usage --min 5    # seulement les dossiers de plus de 5 Go
```
Lecture seule. Affiche l'espace libre, l'objectif « 3/4 libre », les gros consommateurs connus (modèles d'IA, WSL, Windows.old, hibernation…) et l'arbre des plus gros dossiers.

---

# netwatch : surveillance du réseau 24 h/24 via la Freebox, alertes Telegram

La Freebox (allumée en permanence) garde la liste de tous les appareils et la date de leur première connexion. `netwatch` l'interroge via l'API officielle Freebox OS et t'envoie un message Telegram à chaque **nouvel appareil**, même arrivé pendant que ton PC était éteint. Il alerte aussi si l'**adresse MAC de la box change** (signe d'ARP spoofing).

```
python -m netwatch setup-freebox     # une fois : valider la demande sur la box
python -m netwatch setup-telegram    # une fois : relier ton bot (@BotFather)
python -m netwatch install           # démarrage automatique avec Windows, sans fenêtre
```
Commandes Telegram : `/appareils`, `/inconnus`, `/ok N`, `/ok tout`, `/bloquer N`, `/debloquer N`, `/bloques`, `/etat`, `/aide`. Seul ton compte Telegram est obéi.

**Blocage** : `python -m netwatch check-blocage` vérifie d'abord, sans rien modifier, que l'API de la box répond comme prévu (permission « Contrôle parental » requise, à accorder dans Freebox OS > Gestion des accès). `/bloquer N` demande une confirmation, place l'appareil dans un profil « NetWatch - Bloqués » à accès Internet refusé, puis relit la box pour vérifier. Les profils existants ne sont jamais modifiés et le PC qui fait tourner NetWatch ne peut pas être bloqué.

**Blocage de sites (tout le réseau)** : `python -m netwatch setup-nextdns` relie ton compte NextDNS (ID de configuration + clé API). Ensuite `/bloquer_site exemple.com`, `/debloquer_site exemple.com`, `/sites_bloques`. Effectif seulement si la Freebox annonce les DNS NextDNS (réglages DHCP). Telegram, NextDNS et Free ne peuvent pas être bloqués.

Après chaque mise à jour : `git pull` puis `python -m netwatch restart`.

Les secrets (token de la box, token du bot, clé NextDNS) sont stockés dans `%APPDATA%\netwatch`, jamais dans le dépôt. `python -m netwatch uninstall` arrête NetWatch pour de bon (arrêt + retrait du démarrage automatique).
