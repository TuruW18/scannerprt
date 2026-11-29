# CLAUDE.md : contexte du projet pour les sessions Claude Code

Lis ce fichier en entier avant d'agir. Il résume les décisions prises avec l'utilisateur
lors des sessions précédentes. Réponds **en français**, simplement : l'utilisateur est
étudiant en BTS CIEL (cybersécurité), sous Windows 11 **ARM64**, PowerShell, Python 3.12.

## Le projet

Dépôt `scannerprt` : à l'origine un scanner de ports C++ (`Scannerprt.cpp`, WinSock), étendu
avec trois outils Python (stdlib uniquement, sauf `send2trash`). Branche de travail :
`claude/ai-network-analysis-vpau0y`. Détails d'utilisation dans `README.md`.

| Dossier | Rôle |
|---|---|
| `netai/` | Analyse du réseau local : découverte, scan de ports, bannières, moteur de règles, agent IA local (Ollama, modèle `qwen3.5:4b`) qui rédige un rapport. `python -m netai` |
| `diskai/` | Ménage du disque : `python -m diskai` (candidats), `--export` / `--apply decisions.json` (Claude décide), `diskai.remove` (suppression de dossiers), `diskai.downloads` (téléchargements triés), `diskai.usage` (carte du disque). Tout part à la Corbeille. |
| `netwatch/` | Surveillance 24 h/24 via l'API Freebox OS + bot Telegram : alertes nouvel appareil, détection de changement de MAC de la box (ARP spoofing), `/bloquer N` (profils Freebox), `/bloquer_site` (NextDNS). Tourne en arrière-plan (`install`, `restart`, `stop`, `status`). |

## Règles de l'utilisateur (NE JAMAIS les enfreindre)

- **Jamais supprimer** : rien qui concerne **Kali** (chemin contenant « kali », disques WSL/VM),
  **aucune vidéo**, **aucune photo/image**, rien de **VS Code**. Codé dans `diskai/safety.py`.
- **Imprimantes** : ne jamais envoyer de données ni se connecter aux ports 515 et 9100-9107
  (une imprimante a déjà imprimé des pages à cause d'un ancien bug). Exclus dans `netai/scanner.py`.
- **Moindre privilège** sur la Freebox : NetWatch n'a que « Gestion des profils utilisateur »
  (+ éventuellement « Accès au contrôle parental »). Ne jamais conseiller de cocher
  « Modification des réglages de la Freebox » ni les autres droits.
- La box appartient aux **parents** de l'utilisateur, qui ont le mot de passe administrateur.
  Tout réglage de la box ou blocage touchant la famille se fait avec eux.
- Toute suppression : liste montrée d'abord, confirmation explicite, Corbeille.
- Ne jamais committer de secrets. Ils sont dans `%APPDATA%\netwatch\config.json`.
- Ne pas lancer NetWatch depuis un PowerShell **administrateur** (sinon impossible à arrêter
  depuis une fenêtre normale ; `install`/`restart` le refusent désormais).

## État d'avancement (à la fin de la session précédente)

Fait :
- `netai` fonctionne ; Ollama installé avec `qwen3.5:4b`.
- Ménage disque effectué (temp, caches, installeurs, logiciels désinstallés). Objectif
  « 3/4 du disque libre » jugé irréaliste (Windows + vidéos + WSL protégés) ; d'autres
  pistes ont été proposées (hibernation, DISM, jeux, logiciels en double), à l'appréciation
  de l'utilisateur.
- NetWatch configuré (Freebox autorisée, bot Telegram relié, permission profils accordée).
- NextDNS relié (`setup-nextdns`), IP liée (`nextdns-info`).

En cours / à faire :
1. **Filtrage de sites inopérant** : le PC utilise encore la box comme DNS (`192.168.1.254`).
   Il faut remplacer **Serveur DNS 1** et **DNS 2** dans Freebox OS → Paramètres → mode avancé
   → Réseau local → **DHCP** par les deux adresses IPv4 affichées par
   `python -m netwatch nextdns-info`. Le champ DNS 1 semblait **grisé** : vérifier s'il est
   modifiable ; sinon piste « option DHCP n°6 » (format non vérifié) ou configuration
   NextDNS par appareil (Android : DNS privé `<id>.dns.nextdns.io`).
   Puis vérifier : `ipconfig /all | Select-String "Serveurs DNS" -Context 0,3`
   et `Resolve-DnsName <site> -Server <adresse NextDNS> -DnsOnly` (doit donner 0.0.0.0).
   Attention : l'IPv6 de la box, Cloudflare WARP, ProtonVPN et le VPN du navigateur
   peuvent contourner le filtre.
2. Vérifier que NetWatch tourne bien en **version 1.4+** (`python -m netwatch status`) ;
   une ancienne instance lancée en administrateur bloquait l'arrêt.
3. Idées de fonctionnalités IA proposées, non commencées : « détective réseau »
   (questions en langage naturel au bot, avec outils), apprentissage des habitudes des
   appareils, coach cyber BTS, honeypot (local seulement).

## Points techniques utiles

- Après une mise à jour du code : `git pull` puis `python -m netwatch restart`
  (le processus en arrière-plan garde sinon l'ancien code).
- NetWatch écrit `heartbeat.json`, `netwatch.log`, `crash.log` dans `%APPDATA%\netwatch`.
- Les champs exacts de l'API Freebox pour les profils (`network_control`) ont été
  supposés ; `python -m netwatch check-blocage` les vérifie en lecture seule.
- Tester avec de faux serveurs HTTP locaux quand la vraie box n'est pas accessible.
