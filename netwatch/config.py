"""Configuration et état de netwatch (hors du dépôt Git : contient des secrets)."""

import json
import os
from pathlib import Path


def config_dir():
    override = os.environ.get("NETWATCH_DIR")
    if override:
        base = Path(override)
    elif os.name == "nt":
        base = Path(os.environ.get("APPDATA", Path.home())) / "netwatch"
    else:
        base = Path.home() / ".config" / "netwatch"
    base.mkdir(parents=True, exist_ok=True)
    return base


def _load(name, default):
    path = config_dir() / name
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return default


def _save(name, data):
    path = config_dir() / name
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)  # écriture atomique


def load_config():
    cfg = _load("config.json", {})
    cfg.setdefault("freebox_url", os.environ.get("NETWATCH_FREEBOX_URL", "http://mafreebox.freebox.fr"))
    cfg.setdefault("telegram_api", os.environ.get("NETWATCH_TELEGRAM_API", "https://api.telegram.org"))
    cfg.setdefault("interval", 120)
    return cfg


def save_config(cfg):
    _save("config.json", cfg)


def load_state():
    state = _load("state.json", {})
    state.setdefault("devices", {})      # mac -> infos
    state.setdefault("next_id", 1)
    state.setdefault("tg_offset", 0)
    state.setdefault("gateway_mac", None)
    state.setdefault("initialized", False)
    return state


def save_state(state):
    _save("state.json", state)
