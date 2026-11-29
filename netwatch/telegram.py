"""Envoi d'alertes et lecture des commandes via un bot Telegram."""

import json
import urllib.error
import urllib.parse
import urllib.request


class TelegramError(RuntimeError):
    pass


class Telegram:
    def __init__(self, token, chat_id=None, api="https://api.telegram.org"):
        self.token, self.chat_id, self.api = token, chat_id, api.rstrip("/")

    def _call(self, method, params=None, timeout=15):
        data = urllib.parse.urlencode(params or {}).encode()
        req = urllib.request.Request(f"{self.api}/bot{self.token}/{method}", data=data)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                payload = json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 401:
                raise TelegramError("Token du bot invalide.") from e
            raise TelegramError(f"Telegram a répondu {e.code}") from e
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise TelegramError(f"Telegram injoignable ({e})") from e
        if not payload.get("ok"):
            raise TelegramError(payload.get("description", "erreur Telegram"))
        return payload["result"]

    def me(self):
        return self._call("getMe")

    def send(self, text):
        # Découpe : Telegram limite un message à 4096 caractères.
        for i in range(0, len(text), 4000):
            self._call("sendMessage", {"chat_id": self.chat_id, "text": text[i:i + 4000],
                                       "disable_web_page_preview": "true"})

    def updates(self, offset):
        """Nouveaux messages depuis offset. Renvoie (messages, nouvel offset)."""
        msgs = []
        for u in self._call("getUpdates", {"offset": offset, "timeout": 0}):
            offset = max(offset, u["update_id"] + 1)
            m = u.get("message") or {}
            if m.get("text"):
                msgs.append({"chat_id": m["chat"]["id"], "text": m["text"].strip(),
                             "from": (m.get("from") or {}).get("first_name", "")})
        return msgs, offset
