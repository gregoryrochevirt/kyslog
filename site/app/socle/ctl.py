# SPDX-License-Identifier: AGPL-3.0-or-later
"""<appli>-ctl : commandes de secours lancées dans le conteneur (socle appliances § 3.2, socle applis § 2.2).

    docker exec <appli> <appli>-ctl enroll-code [--new]   affiche (ou renouvelle) le code d'enrôlement
    docker exec <appli> <appli>-ctl reset-admin           efface les comptes administrateurs locaux, ferme les
                                                          sessions, écrit un nouveau code d'enrôlement
    docker exec <appli> <appli>-ctl version
"""
from __future__ import annotations

import sys

from .messages import texte


def main(appli, argv: list[str] | None = None) -> int:
    from .acces import Acces
    from .audit import Audit
    from .stockage import Stockage

    a = list(sys.argv[1:] if argv is None else argv)
    cmd = a[0] if a else ""
    if cmd == "version":
        print(f"{appli.nom} {appli.version}")
        return 0
    if cmd not in ("enroll-code", "reset-admin"):
        print(__doc__.replace("<appli>", appli.nom))
        return 2
    stock = Stockage(appli.base)
    stock.migrer_v1()
    acces = Acces(appli, stock, Audit(stock))
    if cmd == "enroll-code":
        if not acces.besoin_enrolement():
            print(f"{texte('enrol.deja_fait', 'fr')} / {texte('enrol.deja_fait', 'en')}", file=sys.stderr)
            return 1
        code = acces.code_enrolement(nouveau="--new" in a)
        print(f"Code d'enrôlement / Enrolment code : {code}")
        return 0
    code = acces.reset_admin()
    print(texte("console.reset", "fr", code=code))
    print(texte("console.reset", "en", code=code))
    return 0
