# SPDX-License-Identifier: AGPL-3.0-or-later
"""Messages du socle commun (clé -> français, anglais), renvoyés par l'API sous la forme
{"detail": "<texte dans la langue de la requête>", "key": "<clé>"} ; l'interface traduit aussi par la clé.

Les clés auth.*, enrol.*, compte.*, totp.*, console.* sont celles de docs/socle-appliances-acces-admin.md § 4 (texte
mot pour mot). Les autres sont propres au socle (accès, jetons, configuration, alertes). `{nom}` = nom de l'appli.
"""
from __future__ import annotations

LANGUES = ("fr", "en")

MESSAGES: dict[str, tuple[str, str]] = {
    # --- socle appliances § 4 (mot pour mot)
    "auth.refus": ("Identifiant, mot de passe ou code refusé.", "Invalid user name, password or code."),
    "auth.totp_requis": ("Saisir le code à 6 chiffres de l'application d'authentification.",
                         "Enter the 6-digit code from the authenticator app."),
    "auth.totp_faux": ("Code incorrect : vérifier l'heure du téléphone, puis réessayer.",
                       "Incorrect code: check the phone's clock, then try again."),
    "auth.trop_essais": ("Trop d'échecs : réessayer dans 5 minutes.", "Too many failed attempts: try again in 5 minutes."),
    "auth.session": ("Session expirée : se reconnecter.", "Session expired: sign in again."),
    "enrol.code_faux": ("Code d'enrôlement incorrect (affiché par « {ou} »).", "Incorrect enrolment code (shown by \"{ou}\")."),
    "enrol.deja_fait": ("Le compte administrateur existe déjà.", "The administrator account already exists."),
    "enrol.expire": ("Session d'enrôlement expirée : recommencer.", "Enrolment session expired: start again."),
    "compte.identifiant": ("Identifiant : 3 à 32 caractères, minuscule en tête, puis minuscules, chiffres, « _ » ou « - ».",
                           "User name: 3 to 32 characters, lowercase letter first, then lowercase letters, digits, \"_\" or \"-\"."),
    "compte.mdp_court": ("Mot de passe : 12 caractères minimum.", "Password: at least 12 characters."),
    "compte.mdp_differents": ("Les deux mots de passe diffèrent.", "The two passwords differ."),
    "compte.mdp_actuel": ("Mot de passe actuel incorrect.", "Current password is incorrect."),
    "compte.mdp_change": ("Mot de passe changé.", "Password changed."),
    "totp.active": ("Double authentification activée.", "Two-factor authentication enabled."),
    "totp.desactive": ("Double authentification désactivée.", "Two-factor authentication disabled."),
    "totp.secret": ("À saisir dans l'application si le QR code ne peut pas être scanné.",
                    "Enter it in the app if the QR code cannot be scanned."),
    "console.reset": ("Compte administrateur réinitialisé ; nouveau code d'enrôlement : {code}",
                      "Administrator account reset; new enrolment code: {code}"),
    "console.ovf_refuse": ("Mot de passe du fichier refusé ({raison}) : code d'enrôlement affiché ci-dessous.",
                           "File password rejected ({raison}): enrolment code shown below."),
    # --- requêtes
    "auth.requis": ("Non authentifié.", "Not authenticated."),
    "auth.reauth": ("Confirmer avec le mot de passe ou le code TOTP.", "Confirm with your password or TOTP code."),
    "auth.droit": ("Droit insuffisant (rôle {role} requis).", "Insufficient rights ({role} role required)."),
    "auth.csrf": ("En-tête X-Requested-With: {nom} requis.", "X-Requested-With: {nom} header required."),
    "auth.ticket": ("Étape de connexion expirée : recommencer.", "Sign-in step expired: start again."),
    "auth.ad_groupe": ("Aucun groupe Active Directory autorisé pour {nom} ({groupes}).",
                       "No Active Directory group allowed for {nom} ({groupes})."),
    "auth.oidc_groupe": ("Aucun groupe Keycloak autorisé pour {nom} ({groupes}).",
                         "No Keycloak group allowed for {nom} ({groupes})."),
    "auth.oidc_inactif": ("Keycloak n'est pas activé.", "Keycloak is not enabled."),
    "auth.oidc_retour": ("Retour Keycloak invalide ou expiré : recommencer.", "Invalid or expired Keycloak callback: start again."),
    "auth.oidc_echange": ("Échange du code refusé par Keycloak (HTTP {code}).", "Code exchange rejected by Keycloak (HTTP {code})."),
    "auth.oidc_jeton": ("id_token refusé : {e}", "id_token rejected: {e}"),
    "auth.oidc_erreur": ("Keycloak : {e}", "Keycloak: {e}"),
    "auth.trop_cnx": ("Trop de connexions en cours.", "Too many sign-ins in progress."),
    "corps.json": ("Corps JSON (objet) attendu.", "JSON body (object) expected."),
    "champ.texte": ("{champ} : texte de {n} caractères au plus.", "{champ}: text of at most {n} characters."),
    "champ.booleen": ("{champ} : booléen attendu.", "{champ}: boolean expected."),
    "champ.url": ("{champ} : URL http(s) attendue.", "{champ}: http(s) URL expected."),
    "champ.entier": ("{champ} : entier de {min} à {max}.", "{champ}: integer from {min} to {max}."),
    "champ.choix": ("{champ} : valeur parmi {choix}.", "{champ}: one of {choix}."),
    "champ.email": ("{champ} : adresse e-mail invalide : {v}", "{champ}: invalid e-mail address: {v}"),
    # --- comptes et rôles
    "compte.existe": ("Ce compte local existe déjà.", "This local account already exists."),
    "compte.inconnu": ("Compte local inconnu.", "Unknown local account."),
    "compte.dernier_admin": ("Dernier administrateur local : en créer un autre avant de supprimer ou rétrograder celui-ci.",
                             "Last local administrator: create another one before deleting or demoting this one."),
    "compte.role": ("Rôle : reader, operator ou admin.", "Role: reader, operator or admin."),
    "compte.local_seul": ("Action réservée aux comptes locaux.", "Only for local accounts."),
    "totp.deja": ("La double authentification est déjà activée.", "Two-factor authentication is already enabled."),
    "totp.absente": ("La double authentification n'est pas activée.", "Two-factor authentication is not enabled."),
    "totp.reinit": ("Double authentification réinitialisée pour {u}.", "Two-factor authentication reset for {u}."),
    # --- accès centralisé
    "acces.groupes_liste": ("Groupes : liste de 50 noms au plus.", "Groups: list of at most 50 names."),
    "acces.groupe_invalide": ("Nom de groupe invalide : {g}", "Invalid group name: {g}"),
    "acces.un_groupe": ("Au moins un groupe autorisé (administrateur, opérateur ou lecture).",
                        "At least one allowed group (administrator, operator or read-only)."),
    "acces.oidc_requis": ("Émetteur et client obligatoires pour activer Keycloak.",
                          "Issuer and client are required to enable Keycloak."),
    "acces.oidc_secret": ("Secret du client Keycloak manquant.", "Keycloak client secret missing."),
    "acces.oidc_emetteur": ("Renseigner l'émetteur puis enregistrer.", "Fill in the issuer, then save."),
    "acces.oidc_injoignable": ("Keycloak injoignable : {e}", "Keycloak unreachable: {e}"),
    "acces.oidc_annonce": ("Émetteur annoncé différent : {e}", "Announced issuer differs: {e}"),
    "acces.ad_serveurs": ("Serveurs : liste (10 au plus).", "Servers: list (10 at most)."),
    "acces.ad_serveur": ("Serveur invalide : {s} (ldaps://dc01.exemple.lan:636)", "Invalid server: {s} (ldaps://dc01.example.lan:636)"),
    "acces.ad_attribut": ("Attribut : sAMAccountName, userPrincipalName, uid ou mail.",
                          "Attribute: sAMAccountName, userPrincipalName, uid or mail."),
    "acces.ad_pem": ("Certificat de l'autorité : PEM attendu.", "Authority certificate: PEM expected."),
    "acces.ad_requis": ("Serveur, base de recherche et compte de liaison obligatoires pour activer l'AD.",
                        "Server, search base and bind account are required to enable Active Directory."),
    "acces.ad_mdp": ("Mot de passe du compte de liaison manquant.", "Bind account password missing."),
    "acces.ad_liaison": ("Compte de liaison refusé par l'annuaire (DN/UPN ou mot de passe).",
                         "Bind account rejected by the directory (DN/UPN or password)."),
    "acces.ad_injoignable": ("Annuaire injoignable : {e}", "Directory unreachable: {e}"),
    "acces.ad_renseigner": ("Renseigner serveur, base et compte de liaison puis enregistrer.",
                            "Fill in server, base and bind account, then save."),
    "acces.dernier_moyen": ("Dernier moyen d'accès : activer Keycloak ou l'AD avant de supprimer ce compte.",
                            "Last way in: enable Keycloak or Active Directory before deleting this account."),
    # --- jetons
    "jeton.nom": ("Nom du jeton : 1 à 64 caractères.", "Token name: 1 to 64 characters."),
    "jeton.expire": ("Expiration : 1 à 3650 jours, ou vide.", "Expiry: 1 to 3650 days, or empty."),
    "jeton.inconnu": ("Jeton inconnu.", "Unknown token."),
    "jeton.trop": ("Trop de jetons (100 au plus).", "Too many tokens (100 at most)."),
    # --- configuration
    "config.yaml": ("Fichier de configuration illisible : {e}", "Unreadable configuration file: {e}"),
    "config.format": ("Ce n'est pas un fichier de configuration {nom} (clé « {nom}_config » absente).",
                      "This is not a {nom} configuration file (key \"{nom}_config\" missing)."),
    "config.section": ("Section inconnue : {s}", "Unknown section: {s}"),
    "config.phrase": ("Phrase de passe : 12 caractères minimum.", "Passphrase: at least 12 characters."),
    "config.phrase_fausse": ("Phrase de passe incorrecte : secrets illisibles.", "Wrong passphrase: secrets cannot be read."),
    "config.apercu": ("Aperçu expiré ou inconnu : refaire l'aperçu.", "Preview expired or unknown: preview again."),
    "config.revision": ("Révision inconnue ou déjà défaite.", "Unknown or already reverted revision."),
    # --- alertes
    "alertes.serveur": ("Serveur d'envoi : nom d'hôte attendu.", "Sending server: host name expected."),
    "alertes.port": ("Port : 1 à 65535.", "Port: 1 to 65535."),
    "alertes.dest": ("Ajouter au moins un destinataire.", "Add at least one recipient."),
    "alertes.envoi": ("Envoi refusé : {e}", "Sending failed: {e}"),
    "alertes.inactif": ("Alertes par e-mail désactivées.", "E-mail alerts are disabled."),
    "alertes.oauth_cfg": ("OAuth 2.0 : enregistrer d'abord le tenant et l'identifiant d'application.",
                          "OAuth 2.0: save the tenant and application ID first."),
    "alertes.oauth_attente": ("Connexion Microsoft pas encore validée : terminer sur la page Microsoft puis réessayer.",
                              "Microsoft sign-in not confirmed yet: finish on the Microsoft page, then try again."),
    "alertes.oauth_ko": ("OAuth 2.0 refusé par Microsoft : {e}", "OAuth 2.0 rejected by Microsoft: {e}"),
    "alertes.probleme": ("Problème inconnu.", "Unknown problem."),
}


def texte(cle: str, langue: str, **p) -> str:
    fr, en = MESSAGES.get(cle, (cle, cle))
    s = en if langue == "en" else fr
    try:
        return s.format(**p)
    except (KeyError, IndexError):
        return s


def langue_requete(entetes, defaut: str = "en") -> str:
    """Langue choisie par le navigateur : en-tête X-Langue (posé par l'interface depuis localStorage), sinon la
    première langue connue d'Accept-Language, sinon `defaut`."""
    v = (entetes.get("x-langue") or "").strip().lower()[:2]
    if v in LANGUES:
        return v
    for morceau in (entetes.get("accept-language") or "").split(","):
        c = morceau.strip().lower()[:2]
        if c in LANGUES:
            return c
    return defaut if defaut in LANGUES else "en"


class Refus(Exception):
    """Refus d'accès ou paramètre invalide : code HTTP + clé de message (+ paramètres)."""

    def __init__(self, code: int, cle: str, **params):
        super().__init__(texte(cle, "fr", **params))
        self.code = code
        self.cle = cle
        self.params = params
        self.extra: dict = {}

    @property
    def message(self) -> str:
        return texte(self.cle, "fr", **self.params)

    def corps(self, langue: str) -> dict:
        return {"detail": texte(self.cle, langue, **self.params), "key": self.cle, **self.extra}
