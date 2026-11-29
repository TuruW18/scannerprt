"""Blocage de sites pour tout le réseau via la liste de blocage NextDNS.

API : https://nextdns.github.io/api/  (clé API dans « Mon compte » sur nextdns.io)
Le blocage n'a d'effet que si les appareils utilisent NextDNS (DNS annoncé
par la Freebox), d'où la vérification via test.nextdns.io.
"""

import json
import re
import urllib.error
import urllib.request

# Domaines qu'on refuse de bloquer : on se couperait du bot, du filtre ou de la box.
PROTECTED = ("telegram.org", "telegram.me", "t.me", "nextdns.io", "freebox.fr", "free.fr",
             "mafreebox.freebox.fr")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


class NextDNSError(RuntimeError):
    pass


def normalize(text):
    """'https://www.Exemple.com/page' -> 'exemple.com'. Lève NextDNSError si invalide."""
    d = text.strip().lower()
    d = re.split(r"[/?#:]", re.sub(r"^[a-z]+://", "", d))[0]
    if d.startswith("www."):
        d = d[4:]
    if not DOMAIN_RE.match(d):
        raise NextDNSError(f"« {text} » n'est pas un nom de domaine valide (ex. : exemple.com).")
    for p in PROTECTED:
        if d == p or d.endswith("." + p) or p.endswith("." + d):
            raise NextDNSError(f"Je refuse de bloquer {d} : ça couperait le bot, le filtre ou la box.")
    return d


class NextDNS:
    def __init__(self, api_key, profile, api="https://api.nextdns.io", test_url="https://test.nextdns.io"):
        self.key, self.profile = api_key, profile
        self.api, self.test_url = api.rstrip("/"), test_url

    def _call(self, method, path, body=None):
        req = urllib.request.Request(
            f"{self.api}{path}", method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"X-Api-Key": self.key, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise NextDNSError("Clé API NextDNS refusée.") from e
            if e.code == 404:
                raise NextDNSError("Profil NextDNS introuvable (vérifie l'ID de configuration).") from e
            raise NextDNSError(f"NextDNS a répondu {e.code}.") from e
        except (urllib.error.URLError, OSError) as e:
            raise NextDNSError(f"NextDNS injoignable ({e}).") from e
        payload = json.loads(raw) if raw.strip() else {}
        if payload.get("errors"):
            raise NextDNSError(str(payload["errors"]))
        return payload.get("data")

    def denylist(self):
        return [d["id"] for d in self._call("GET", f"/profiles/{self.profile}/denylist") or []
                if d.get("active", True)]

    def block(self, domain):
        self._call("POST", f"/profiles/{self.profile}/denylist", {"id": domain, "active": True})
        if domain not in self.denylist():  # vérification
            raise NextDNSError("NextDNS n'a pas enregistré le blocage.")

    def unblock(self, domain):
        if domain not in self.denylist():
            raise NextDNSError(f"{domain} n'est pas dans la liste de blocage.")
        self._call("DELETE", f"/profiles/{self.profile}/denylist/{domain}")
        if domain in self.denylist():
            raise NextDNSError("NextDNS n'a pas retiré le site.")

    def setup_info(self):
        """Adresses DNS IPv4/IPv6 propres au profil et infos d'IP liée."""
        return self._call("GET", f"/profiles/{self.profile}/setup") or {}

    def link_ip(self, token, url="https://link-ip.nextdns.io"):
        """Lie l'IP publique actuelle au profil (nécessaire pour le DNS IPv4 classique)."""
        try:
            with urllib.request.urlopen(f"{url}/{self.profile}/{token}", timeout=10) as r:
                return r.read().decode(errors="replace").strip()
        except (urllib.error.URLError, OSError) as e:
            raise NextDNSError(f"Liaison de l'IP impossible ({e}).") from e

    def in_use(self):
        """True si CE PC passe par NextDNS (avec ce profil), False sinon, None si inconnu."""
        try:
            with urllib.request.urlopen(self.test_url, timeout=8) as r:
                info = json.load(r)
        except (urllib.error.URLError, OSError, ValueError):
            return None
        return info.get("status") == "ok" and info.get("profile") in (None, self.profile)
