"""Screenshots of a local demo instance: light and dark themes, English and French (example data only).

1. python tools/demo/seed.py /tmp/kyslog-demo
2. cd site && KYSLOG_DONNEES=/tmp/kyslog-demo KYSLOG_ADRESSE_ANNONCEE=syslog.example.com \
   KYSLOG_PORT_UDP=15514 KYSLOG_PORT_TCP=15514 uvicorn app.main:app --port 18080
3. KYSLOG_DONNEES=/tmp/kyslog-demo KYSLOG_DEMO_UDP=15514 python tools/demo/screenshots.py http://127.0.0.1:18080 [all-screens folder]
   (needs playwright + chromium; PLAYWRIGHT_CHROMIUM=<path> to use an already installed browser)

For each language/theme pair the tool resets the administrator account (`python -m app.ctl reset-admin`, same data
folder), runs the first-start wizard (enrolment code, administrator account with TOTP, central access, done), visits
every page, then signs out and signs in again (password, then TOTP code).
README images (docs/screenshots/<screen>-<en|fr>-<light|dark>.png): dashboard, search, sources, live, settings,
access, first-start, ports, about. Every screen also goes to the optional "all screens" folder.
The interface language is the browser's choice (localStorage "kyslog.lang"), set before each page load.
Every image is then checked by eye before publication.
"""
import os
import random
import socket
import subprocess
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

RACINE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RACINE / "site"))
from app.socle.acces import totp_a  # noqa: E402

URL = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:18080"
TOUT = Path(sys.argv[2]) if len(sys.argv) > 2 else None
OUT = RACINE / "docs" / "screenshots"
DONNEES = Path(os.environ["KYSLOG_DONNEES"])
README = {"dashboard", "search", "sources", "live", "settings", "access", "first-start", "ports", "about"}
COMBOS = [("en", "light"), ("en", "dark"), ("fr", "light"), ("fr", "dark")]
MDP = "demo-password-2026"


def rafale():
    """Burst of RFC 5424 demo messages (example.com hosts) to the local listener, for the Live screen."""
    port = int(os.environ.get("KYSLOG_DEMO_UDP", "0"))
    if not port:
        return
    rnd = random.Random(7)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    lignes = [("core-sw01.example.com", "LINK", 190, "Interface GigabitEthernet1/0/{n}, changed state to up"),
              ("edge-fw01.example.com", "filterlog", 132, "block in on wan: 203.0.113.{n} -> 198.51.100.20 tcp/22"),
              ("web01.example.com", "nginx", 30, "203.0.113.{n} - - \"GET /api/v1/status HTTP/1.1\" 200 512"),
              ("db01.example.com", "postgres", 27, "could not receive data from client: Connection reset by peer"),
              ("esx01.example.com", "Hostd", 14, "Event {n} : Virtual machine web-{n:02d} powered on")]
    for _ in range(40):
        h, a, pri, m = rnd.choice(lignes)
        s.sendto(f"<{pri}>1 - {h} {a} - - - {m.format(n=rnd.randint(1, 48))}".encode(), ("127.0.0.1", port))
    s.close()


def prendre(page, nom, lang, theme, attente=1200, plein=False):
    page.wait_for_timeout(attente)
    fichier = f"{nom}-{lang}-{theme}.png"
    if nom in README:
        page.screenshot(path=str(OUT / fichier), full_page=plein)
    if TOUT:
        page.screenshot(path=str(TOUT / fichier), full_page=plein)


def reinitialiser():
    subprocess.run([sys.executable, "-m", "app.ctl", "reset-admin"], cwd=RACINE / "site", check=True,
                   env={**os.environ, "KYSLOG_DONNEES": str(DONNEES)}, stdout=subprocess.DEVNULL)
    return (DONNEES / "secrets" / "enroll-code").read_text().strip()


def assistant(page, lang, theme):
    code = reinitialiser()
    page.goto(URL + "/")
    page.wait_for_selector("#w-code")
    page.fill("#w-code", code)
    prendre(page, "first-start", lang, theme, 400)
    page.click("button[type=submit]")
    page.wait_for_selector("#w-p")
    page.fill("#w-p", MDP)
    page.fill("#w-p2", MDP)
    prendre(page, "wizard-account", lang, theme, 400)
    page.click("button[type=submit]")
    page.wait_for_selector("[data-secret]")
    cle_totp = page.locator("[data-secret]").inner_text().replace(" ", "")
    prendre(page, "wizard-totp", lang, theme, 400)
    page.fill("#w-t", totp_a(cle_totp, int(time.time())))
    page.click("button[type=submit]")
    page.wait_for_selector("#w-suite")
    page.evaluate("() => window.scrollTo(0, 0)")
    prendre(page, "wizard-access", lang, theme, 400)
    page.click("#w-suite")
    page.wait_for_selector("#w-ouvrir")
    prendre(page, "wizard-done", lang, theme, 400)
    page.click("#w-ouvrir")
    page.wait_for_selector("#nav-admin a")
    page.mouse.move(1430, 890)  # no chart tooltip under the pointer
    return cle_totp


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    if TOUT:
        TOUT.mkdir(parents=True, exist_ok=True)
    chrome = os.environ.get("PLAYWRIGHT_CHROMIUM") or None
    with sync_playwright() as p:
        nav = p.chromium.launch(executable_path=chrome)
        for lang, theme in COMBOS:
            ctx = nav.new_context(viewport={"width": 1440, "height": 900}, color_scheme=theme,
                                  locale="fr-FR" if lang == "fr" else "en-US")
            ctx.add_init_script(f"localStorage.setItem('kyslog.lang', '{lang}')")
            page = ctx.new_page()
            cle_totp = assistant(page, lang, theme)
            page.goto(URL + "/#/tableau")
            prendre(page, "dashboard", lang, theme, 1800)
            page.goto(URL + "/#/journaux?q=failed")
            page.wait_for_timeout(1500)
            ligne = page.locator("table tbody tr").first
            if ligne.count():
                ligne.click()
            prendre(page, "search", lang, theme)
            page.keyboard.press("Escape")
            for route, nom in (("sources", "sources"), ("settings", "settings"), ("access", "access"),
                               ("system", "system"), ("updates", "updates"), ("config", "config"),
                               ("alerts", "alerts"), ("audit", "audit"), ("ports", "ports"), ("about", "about")):
                page.goto(URL + f"/#/{route}")
                prendre(page, nom, lang, theme, 1500)
            page.goto(URL + "/#/direct")
            page.wait_for_timeout(1200)
            rafale()
            prendre(page, "live", lang, theme, 1500)
            page.goto(URL + "/#/tableau")
            page.wait_for_timeout(800)
            page.click("#tb-user")
            prendre(page, "user-menu", lang, theme, 400)
            page.click("[data-act=compte]")
            prendre(page, "my-account", lang, theme, 800)
            page.keyboard.press("Escape")
            page.click("#tb-user")
            page.click("[data-act=deconnexion]")
            page.wait_for_selector("#cx-u")
            page.fill("#cx-u", "kyslog-admin")
            page.fill("#cx-p", MDP)
            prendre(page, "login", lang, theme, 400)
            page.click("button[type=submit]")
            page.wait_for_selector("#cx-t")
            prendre(page, "login-totp", lang, theme, 400)
            page.fill("#cx-t", totp_a(cle_totp, int(time.time()) + 30))
            page.click("button[type=submit]")
            page.wait_for_selector("#nav-admin a")
            ctx.close()
        nav.close()


if __name__ == "__main__":
    main()
