#!/usr/bin/env python3
"""Génère la page Ports de kyslog à partir de tools/docs/ports_data.py :
docs/images/ports-*-{fr,en}.svg, docs/ports.md, docs/ports.en.md, docs/ports.html et le module de l'interface
site/app/static/ports-data.js (page Administration › Ports, affichée par le composant commun ports-view.js).

Usage : python3 tools/docs/schema-ports.py
"""
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
RACINE = ICI.parents[1]
sys.path.insert(0, str(ICI))
import ports_schema  # noqa: E402
from ports_data import DONNEES  # noqa: E402

if __name__ == '__main__':
    for p in ports_schema.generer(DONNEES, RACINE, ui_js=RACINE / 'site' / 'app' / 'static' / 'ports-data.js'):
        print(p.relative_to(RACINE))
