"""Langue de kyslog (fr | en), réglée dans Réglages › Général (réglage `langue`, défaut KYSLOG_LANGUE ou en).

Les messages d'erreur du serveur sont écrits en français ; `traduire()` les rend en anglais quand la langue est `en`
(motifs ancrés : un message inconnu reste tel quel, jamais vide)."""
from __future__ import annotations

import re

LANGUES = ("fr", "en")

_EN: list[tuple[str, str]] = [
    (r"droit insuffisant \(rôle administrateur requis\)", "insufficient rights (administrator role required)"),
    (r"en-tête X-Requested-With: kyslog requis", "X-Requested-With: kyslog header required"),
    (r"non authentifié", "not authenticated"),
    (r"corps JSON attendu", "JSON body expected"),
    (r"objet JSON attendu", "JSON object expected"),
    (r"corps JSON \{retention_jours: entier, langue: fr\|en\} attendu",
     "JSON body {retention_jours: integer, langue: fr|en} expected"),
    (r"corps JSON \{(.*)\} attendu", r"JSON body {\1} expected"),
    (r"depuis doit précéder jusqua", "depuis must be before jusqua"),
    (r"gravite_max : 0 à 7", "gravite_max: 0 to 7"),
    (r"recherche trop longue \(500 caractères max\)", "search too long (500 characters max)"),
    (r"facilité inconnue : (.*)", r"unknown facility: \1"),
    (r"recherche plein texte invalide : (.*)", r"invalid full-text search: \1"),
    (r"(.*) : date ISO 8601 attendue", r"\1: ISO 8601 date expected"),
    (r"message introuvable \(purgé par la rétention \?\)", "message not found (purged by retention?)"),
    (r"dernier moyen d'accès : activer Keycloak ou l'AD avant de supprimer ce compte",
     "last way in: enable Keycloak or Active Directory before deleting this account"),
    (r"retention_jours : entier de 1 à 3650", "retention_jours: integer from 1 to 3650"),
    (r"langue : fr ou en", "langue: fr or en"),
    (r"Keycloak n'est pas activé", "Keycloak is not enabled"),
    (r"assistant expiré : recommencer", "wizard expired: start again"),
    (r"code TOTP incorrect : vérifier l'heure du téléphone", "wrong TOTP code: check the phone's clock"),
    (r"compte de liaison refusé par l'annuaire \(DN/UPN ou mot de passe\)",
     "bind account rejected by the directory (DN/UPN or password)"),
    (r"retour Keycloak invalide ou expiré : recommencer", "invalid or expired Keycloak callback: start again"),
    (r"code d'installation invalide \(journaux du conteneur : docker logs kyslog\)",
     "invalid installation code (container logs: docker logs kyslog)"),
    (r"identifiant et mot de passe requis", "username and password required"),
    (r"identifiants invalides", "invalid credentials"),
    (r"identifiants ou code TOTP invalides", "invalid credentials or TOTP code"),
    (r"mot de passe requis", "password required"),
    (r"id_token refusé : (.*)", r"id_token rejected: \1"),
    (r"échange du code refusé par Keycloak \(HTTP (\d+)\)", r"code exchange rejected by Keycloak (HTTP \1)"),
    (r"aucun groupe AD autorisé pour kyslog \((.*)\)", r"no Active Directory group allowed for kyslog (\1)"),
    (r"aucun groupe Keycloak autorisé pour kyslog \((.*)\)", r"no Keycloak group allowed for kyslog (\1)"),
    (r"Keycloak : (.*)", r"Keycloak: \1"),
    (r"compte local inconnu", "unknown local account"),
    (r"ce compte local existe déjà", "this local account already exists"),
    (r"kyslog est déjà installé : se connecter", "kyslog is already installed: sign in"),
    (r"attribut_utilisateur : sAMAccountName, userPrincipalName, uid ou mail",
     "attribut_utilisateur: sAMAccountName, userPrincipalName, uid or mail"),
    (r"au moins un groupe autorisé \(admin ou lecture\)", "at least one allowed group (admin or read-only)"),
    (r"ca_pem : certificat PEM attendu", "ca_pem: PEM certificate expected"),
    (r"groupes : liste de 50 noms au plus", "groups: list of at most 50 names"),
    (r"identifiant : minuscules, chiffres, \. _ -, 3 à 32 caractères, commence par une lettre",
     "username: lowercase letters, digits, . _ -, 3 to 32 characters, starting with a letter"),
    (r"mot de passe : 12 caractères minimum", "password: 12 characters minimum"),
    (r"mot de passe du compte de liaison manquant", "bind account password missing"),
    (r"mot de passe du compte de liaison non enregistré", "bind account password not saved"),
    (r"mot de passe du compte de liaison AD absent", "Active Directory bind account password missing"),
    (r"renseigner l'émetteur puis enregistrer", "fill in the issuer, then save"),
    (r"renseigner serveur, base DN et compte de liaison puis enregistrer",
     "fill in server, base DN and bind account, then save"),
    (r"secret du client Keycloak manquant", "Keycloak client secret missing"),
    (r"secret du client Keycloak absent", "Keycloak client secret missing"),
    (r"serveur, base DN et compte de liaison obligatoires pour activer l'AD",
     "server, base DN and bind account are required to enable Active Directory"),
    (r"serveurs : liste \(10 au plus\)", "servers: list (10 at most)"),
    (r"émetteur et client_id obligatoires pour activer Keycloak", "issuer and client_id are required to enable Keycloak"),
    (r"nom de groupe invalide : (.*)", r"invalid group name: \1"),
    (r"serveur invalide : (.*) \(ldaps://dc01\.exemple\.lan:636\)", r"invalid server: \1 (ldaps://dc01.example.lan:636)"),
    (r"(.*) : URL http\(s\) attendue", r"\1: http(s) URL expected"),
    (r"(.*) : booléen", r"\1: boolean"),
    (r"(.*) : texte de (\d+) caractères au plus", r"\1: text of at most \2 characters"),
    (r"(.*) : texte", r"\1: text"),
    (r"trop d'échecs : réessayer dans 5 minutes", "too many failures: try again in 5 minutes"),
    (r"trop de connexions en cours", "too many sign-ins in progress"),
    (r"compte de liaison AD refusé par l'annuaire", "Active Directory bind account rejected by the directory"),
    (r"Keycloak injoignable : (.*)", r"Keycloak unreachable: \1"),
    (r"annuaire injoignable : (.*)", r"directory unreachable: \1"),
    (r"émetteur annoncé différent : (.*)", r"announced issuer differs: \1"),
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
