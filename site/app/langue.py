"""Messages d'erreur propres à kyslog (recherche, filtres, réglages), écrits en français ; `traduire()` les rend en
anglais quand la langue de la requête est `en` (choix du navigateur : en-tête X-Langue, sinon Accept-Language).
Motifs ancrés : un message inconnu reste tel quel, jamais vide. Les messages de l'administration commune (accès,
assistant, configuration, alertes) sont dans socle/messages.py, par clé."""
from __future__ import annotations

import re

LANGUES = ("fr", "en")

_EN: list[tuple[str, str]] = [
    (r"corps JSON \{(.*)\} attendu", r"JSON body {\1} expected"),
    (r"depuis doit précéder jusqua", "depuis must be before jusqua"),
    (r"gravite_max : 0 à 7", "gravite_max: 0 to 7"),
    (r"recherche trop longue \(500 caractères max\)", "search too long (500 characters max)"),
    (r"facilité inconnue : (.*)", r"unknown facility: \1"),
    (r"recherche plein texte invalide : (.*)", r"invalid full-text search: \1"),
    (r"(.*) : date ISO 8601 attendue", r"\1: ISO 8601 date expected"),
    (r"message introuvable \(purgé par la rétention \?\)", "message not found (purged by retention?)"),
    (r"(.*) : entier de (-?\d+) à (\d+)", r"\1: integer from \2 to \3"),
]
_MOTIFS = [(re.compile(r"^" + fr + r"$", re.S), en) for fr, en in _EN]


def traduire(texte: str, langue: str) -> str:
    if langue != "en" or not isinstance(texte, str):
        return texte
    for motif, en in _MOTIFS:
        m = motif.match(texte)
        if m:
            return m.expand(en)
    return texte
