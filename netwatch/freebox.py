"""Client minimal de l'API Freebox OS (https://dev.freebox.fr/sdk/os/).

Seule la lecture de la liste des appareils du réseau local est utilisée.
L'app_token n'est jamais envoyé : on prouve qu'on le connaît par un HMAC.
"""

import hashlib
import hmac
import json
import socket
import time
import urllib.error
import urllib.request

APP_ID = "fr.scannerprt.netwatch"
APP_NAME = "NetWatch (scannerprt)"
APP_VERSION = "1.0"


class FreeboxError(RuntimeError):
    def __init__(self, msg, code=None, missing_right=None):
        super().__init__(msg)
        self.code, self.missing_right = code, missing_right


class Freebox:
    def __init__(self, url, app_token=None):
        self.url = url.rstrip("/")
        self.app_token = app_token
        self.session = None
        self._base = None

    # --- HTTP ---------------------------------------------------------
    def _request(self, method, path, body=None, auth=True):
        headers = {"Content-Type": "application/json"}
        if auth and self.session:
            headers["X-Fbx-App-Auth"] = self.session
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                payload = json.load(r)
        except urllib.error.HTTPError as e:
            try:
                payload = json.load(e)
            except ValueError:
                raise FreeboxError(f"HTTP {e.code} sur {path}") from e
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise FreeboxError(f"Freebox injoignable ({e}). Es-tu bien sur le réseau de ta box ?") from e
        if not payload.get("success"):
            raise FreeboxError(payload.get("msg", "erreur inconnue"), payload.get("error_code"),
                               payload.get("missing_right"))
        return payload.get("result")

    def base(self):
        if not self._base:
            req = urllib.request.Request(self.url + "/api_version")
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    info = json.load(r)
            except (urllib.error.URLError, OSError, ValueError) as e:
                raise FreeboxError(f"Freebox introuvable sur {self.url} ({e})") from e
            major = str(info.get("api_version", "8")).split(".")[0]
            self._base = f"{info.get('api_base_url', '/api/')}v{major}"
            self.model = info.get("box_model_name") or info.get("device_name", "Freebox")
        return self._base

    def call(self, method, path, body=None):
        """Appel authentifié, avec reconnexion automatique si la session a expiré."""
        if not self.session:
            self.login()
        try:
            return self._request(method, self.base() + path, body)
        except FreeboxError as e:
            if e.code in ("auth_required", "invalid_session"):
                self.login()
                return self._request(method, self.base() + path, body)
            raise

    # --- Autorisation (une seule fois) ---------------------------------
    def authorize(self, on_pending=print, timeout=180):
        res = self._request("POST", self.base() + "/login/authorize/", {
            "app_id": APP_ID, "app_name": APP_NAME, "app_version": APP_VERSION,
            "device_name": socket.gethostname()}, auth=False)
        token, track = res["app_token"], res["track_id"]
        on_pending("Va valider la demande sur ta Freebox (écran ou bouton de la box)...")
        deadline = time.time() + timeout
        while time.time() < deadline:
            status = self._request("GET", f"{self.base()}/login/authorize/{track}", auth=False)["status"]
            if status == "granted":
                self.app_token = token
                return token
            if status in ("denied", "timeout"):
                raise FreeboxError(f"Autorisation refusée ou expirée ({status}).")
            time.sleep(2)
        raise FreeboxError("Pas de validation sur la box dans le temps imparti.")

    def login(self):
        if not self.app_token:
            raise FreeboxError("Pas encore autorisé : lance 'python -m netwatch setup-freebox'.")
        challenge = self._request("GET", self.base() + "/login/", auth=False)["challenge"]
        password = hmac.new(self.app_token.encode(), challenge.encode(), hashlib.sha1).hexdigest()
        res = self._request("POST", self.base() + "/login/session/",
                            {"app_id": APP_ID, "password": password}, auth=False)
        self.session = res["session_token"]

    # --- Lecture des appareils -----------------------------------------
    def lan_hosts(self):
        """Liste normalisée des appareils connus de la box."""
        hosts = []
        for h in self.call("GET", "/lan/browser/pub/") or []:
            l2 = h.get("l2ident") or {}
            mac = (l2.get("id") or "").upper()
            if not mac:
                continue
            ips = [c.get("addr") for c in h.get("l3connectivities") or []
                   if c.get("af") == "ipv4" and c.get("addr")]
            hosts.append({
                "mac": mac,
                "name": h.get("primary_name") or "",
                "vendor": h.get("vendor_name") or "",
                "type": h.get("host_type") or "",
                "ip": ips[0] if ips else "",
                "active": bool(h.get("active")),
                "first_activity": h.get("first_activity") or 0,
                "last_activity": h.get("last_activity") or 0,
            })
        return hosts

    # --- Profils et contrôle d'accès (blocage) --------------------------
    def profiles(self):
        return self.call("GET", "/profile/") or []

    def create_profile(self, name):
        return self.call("POST", "/profile/", {"name": name, "icon": "/resources/images/profile/profile_01.png"})

    def network_controls(self):
        return self.call("GET", "/network_control/") or []

    def network_control(self, profile_id):
        return self.call("GET", f"/network_control/{profile_id}")

    def set_network_control(self, profile_id, obj):
        return self.call("PUT", f"/network_control/{profile_id}", obj)
