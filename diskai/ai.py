"""Avis de l'IA locale (Ollama) sur les candidats à la suppression.

L'IA ne voit que des métadonnées (chemin, taille, âge), jamais le contenu
des fichiers. Son avis ne peut que PROTÉGER un fichier : elle ne peut pas
ajouter un élément à la suppression.
"""

import json

from netai.agent import OllamaError, _chat, ollama_available  # noqa: F401
from .scan import CATEGORIES, human

SYSTEM = """Tu aides à faire le ménage sur le disque d'un PC Windows.
On te donne une liste de fichiers/dossiers candidats à la suppression (chemin, taille, âge, catégorie).
Pour chaque élément, donne un avis :
- "supprimer" : sans risque (cache, temporaire, installeur obsolète, doublon évident)
- "garder" : semble important (projet, document personnel, sauvegarde, jeu, outil de travail, données d'une application)
- "verifier" : impossible de trancher sans l'utilisateur
Sois prudent : dans le doute, "verifier". Tout ce qui concerne Kali Linux, la sécurité ou des machines virtuelles doit être "garder".
La raison tient en une phrase courte en français."""

SCHEMA = {
    "type": "object",
    "properties": {
        "avis": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "string"},
                    "decision": {"type": "string", "enum": ["supprimer", "garder", "verifier"]},
                    "raison": {"type": "string"},
                },
                "required": ["id", "decision", "raison"],
            },
        },
        "resume": {"type": "string"},
    },
    "required": ["avis", "resume"],
}


def review(items, model, max_items=60, log=print):
    """Ajoute à chaque élément examiné : ai_decision, ai_reason. Renvoie le résumé."""
    # On ne soumet que les éléments individuels les plus lourds (les caches
    # et temporaires sont sans ambiguïté, inutile de les faire juger).
    judged = [i for i in items if i["category"] in ("installeurs", "doublons", "gros")]
    judged = sorted(judged, key=lambda i: -i["size"])[:max_items]
    if not judged:
        return None

    lines = []
    for i in judged:
        lines.append(f'{i["id"]} | {CATEGORIES[i["category"]]} | {human(i["size"])} | '
                     f'{i["path"]} | {i["info"]}')
    log(f"   L'IA examine {len(judged)} éléments...")
    msg = _chat(model, [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": "Candidats :\n" + "\n".join(lines)},
    ], fmt=SCHEMA)
    try:
        data = json.loads(msg.get("content", ""))
    except ValueError:
        log("   Réponse de l'IA illisible, on continue sans son avis.")
        return None

    by_id = {i["id"]: i for i in judged}
    for a in data.get("avis", []):
        item = by_id.get(a.get("id"))
        if not item or a.get("decision") not in ("supprimer", "garder", "verifier"):
            continue
        item["ai_decision"] = a["decision"]
        item["ai_reason"] = a.get("raison", "")
        if a["decision"] != "supprimer":
            item["selected"] = False  # l'IA peut protéger, jamais ajouter
    return data.get("resume")
