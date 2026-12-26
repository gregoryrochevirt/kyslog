"""Socle neutre : aucun nom d'appli écrit en dur dans site/app/socle/ ni dans static/socle/ ; le nom vient de la
configuration du socle (Appli.nom côté serveur, attribut data-appli de <html> côté interface).
Même fichier, tel quel, dans chaque appli qui reprend le socle (kyslog, kisk, automation)."""
import ast
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import app
from app import socle as socle_py

PY = Path(socle_py.__file__).parent
JS = Path(app.__file__).parent / "static" / "socle"
NOMS = re.compile(r"kyslog|kisk|automation", re.I)


def _docstrings(arbre):
    ids = set()
    for n in ast.walk(arbre):
        if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and n.body:
            premier = n.body[0]
            if isinstance(premier, ast.Expr) and isinstance(premier.value, ast.Constant):
                ids.add(id(premier.value))
    return ids


def test_python_sans_nom_en_dur():
    """Chaînes et valeurs par défaut du socle Python : aucun nom d'appli (docstrings et commentaires exclus)."""
    trouves = []
    for f in sorted(PY.glob("*.py")):
        arbre = ast.parse(f.read_text(encoding="utf-8"))
        docs = _docstrings(arbre)
        for n in ast.walk(arbre):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs and NOMS.search(n.value):
                trouves.append(f"{f.name}:{n.lineno} {n.value[:80]!r}")
    assert trouves == []


def test_js_sans_nom_en_dur():
    """Code et textes de static/socle/ : aucun nom d'appli hors commentaires."""
    trouves = []
    for f in sorted(JS.glob("*")):
        code = re.sub(r"/\*.*?\*/", "", f.read_text(encoding="utf-8"), flags=re.S)
        for i, ligne in enumerate(code.splitlines(), 1):
            if not ligne.lstrip().startswith("//") and NOMS.search(ligne):
                trouves.append(f"{f.name}: {ligne.strip()[:100]}")
    assert trouves == []


def test_api_injoignable_porte_le_nom():
    """Le message d'API injoignable (affiché par le noyau de l'appli avec t(), sans paramètre) porte {appli}."""
    s = (JS / "i18n.js").read_text(encoding="utf-8")
    msgs = re.findall(r'"api\.injoignable":\s*"([^"]*)"', s)
    assert len(msgs) == 2 and all("{appli}" in m for m in msgs)


@pytest.mark.skipif(shutil.which("node") is None, reason="node absent : contrôle d'exécution de i18n.js sauté")
@pytest.mark.parametrize("nom", ["appli-de-test", "kisk"])
def test_i18n_remplace_le_nom_au_chargement(nom):
    """i18n.js chargé avec <html data-appli="…"> : plus aucun {appli}, le nom configuré partout, t() sans paramètre."""
    script = (
        "const vm = require('vm'), fs = require('fs');"
        f"global.document = {{ documentElement: {{ dataset: {{ appli: {json.dumps(nom)} }} }} }};"
        "global.I18N = { fr: {}, en: {} };"
        f"vm.runInThisContext(fs.readFileSync({json.dumps(str(JS / 'i18n.js'))}, 'utf8'));"
        "process.stdout.write(JSON.stringify(I18N));"
    )
    r = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    d = json.loads(r.stdout)
    assert len(d["fr"]) > 100 and d["fr"].keys() == d["en"].keys()
    assert not [k for lg in d.values() for k, v in lg.items() if "{appli}" in v]
    assert d["fr"]["api.injoignable"].startswith(f"Serveur {nom} injoignable")
    assert d["en"]["api.injoignable"].startswith(f"{nom} server unreachable")
    autres = {"kyslog", "kisk", "automation"} - {nom}
    assert not [v for lg in d.values() for v in lg.values() if any(a in v for a in autres)]


def test_maj_nom_obligatoire():
    """Mises à jour : le nom de l'appli est un paramètre obligatoire (plus de valeur par défaut propre à une appli)."""
    from app.socle.maj import Maj
    with pytest.raises(TypeError):
        Maj("1.0.0", "o/r")
    m = Maj("1.0.0", "o/appli-de-test", "appli-de-test")
    assert m.nom == "appli-de-test" and m.image == "ghcr.io/o/appli-de-test"
