"""Screenshots for the README (docs/screenshots/): light and dark themes, English and French, from a local demo instance.

1. python tools/demo/seed.py /tmp/kyslog-demo
2. cd site && KYSLOG_DONNEES=/tmp/kyslog-demo KYSLOG_SANS_CLE=1 KYSLOG_ADRESSE_ANNONCEE=syslog.example.com \
   uvicorn app.main:app --port 18080
3. python tools/demo/screenshots.py http://127.0.0.1:18080   (needs playwright + chromium)
Live view: set KYSLOG_DEMO_UDP=<listening UDP port> so a burst of demo messages is sent while the screen is open.
Files: <screen>-<en|fr>-<light|dark>.png. Every image is then checked by eye before publication.
"""
import json
import os
import random
import socket
import sys
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

URL = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:18080"
OUT = Path(__file__).resolve().parents[2] / "docs" / "screenshots"
# (language, theme) pairs: every screen in English light + dark, French light + dark
COMBOS = [("en", "light"), ("en", "dark"), ("fr", "light"), ("fr", "dark")]


def langue(code):
    """The interface language is a server-wide setting (Settings), set here through the API."""
    req = urllib.request.Request(URL + "/api/reglages", data=json.dumps({"langue": code}).encode(), method="PUT",
                                 headers={"Content-Type": "application/json", "X-Requested-With": "kyslog"})
    urllib.request.urlopen(req).read()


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


def prendre(page, nom, lang, theme):
    page.wait_for_timeout(1500)
    page.screenshot(path=str(OUT / f"{nom}-{lang}-{theme}.png"))


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        nav = p.chromium.launch()
        # pass 1: screens fed by the seeded data only; pass 2: Live, with demo bursts (sent from 127.0.0.1, which
        # would otherwise show up in Sources and Search)
        for passe in (1, 2):
            for lang, theme in COMBOS:
                langue(lang)
                ctx = nav.new_context(viewport={"width": 1440, "height": 900}, color_scheme=theme,
                                      locale="fr-FR" if lang == "fr" else "en-US")
                page = ctx.new_page()
                if passe == 2:
                    page.goto(URL + "/#/direct")
                    page.wait_for_timeout(1200)
                    rafale()
                    prendre(page, "live", lang, theme)
                    ctx.close()
                    continue
                page.goto(URL + "/#/tableau")
                prendre(page, "dashboard", lang, theme)
                page.goto(URL + "/#/journaux?q=failed")
                page.wait_for_timeout(1500)
                ligne = page.locator("table tbody tr").first
                if ligne.count():
                    ligne.click()
                prendre(page, "search", lang, theme)
                page.goto(URL + "/#/sources")
                prendre(page, "sources", lang, theme)
                page.goto(URL + "/#/reglages?onglet=acces")
                prendre(page, "settings", lang, theme)
                page.goto(URL + "/#/ports")
                prendre(page, "ports", lang, theme)
                page.goto(URL + "/#/tableau")
                page.wait_for_timeout(800)
                page.evaluate("() => ouvrirAPropos()")
                page.wait_for_timeout(2500)
                prendre(page, "about", lang, theme)
                ctx.close()
        langue("en")
        nav.close()


if __name__ == "__main__":
    main()
