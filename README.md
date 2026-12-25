# kyslog — self-hosted syslog server with a web UI

> **Artificial intelligence is amazing — don't trust it.**
> kyslog was written with the help of an AI: for all its talents, it sometimes gets things wrong, exactly like
> humans do. Check your backups 😊
>
> *L'intelligence artificielle est formidable, ne lui faites pas confiance.*
> *kyslog a été écrit avec l'aide d'une IA : malgré tous ses talents, elle se trompe parfois, exactement comme les
> humains. Vérifiez vos sauvegardes 😊*

kyslog **receives** syslog from your network devices and servers (UDP and TCP), **stores** it in SQLite with a
full-text index, and lets you **search** it, follow it **live**, and watch **statistics** and the state of every
**source** — from a dark, NSX/Clarity-style web interface in **English or French** (chosen in *Settings*).

Authors: Gregory Roche and Claude Code. License: [AGPL-3.0-or-later](LICENSE).

## Screenshots

Taken from a local demo instance (sample hosts under `example.com`, documentation addresses from RFC 5737).
Light and dark themes follow the system setting; the interface is available in English and French.

| Dashboard — messages by severity, top hosts and apps | Dashboard (dark theme) |
|---|---|
| ![Dashboard, light theme](docs/screenshots/dashboard-en-light.png) | ![Dashboard, dark theme](docs/screenshots/dashboard-en-dark.png) |
| **Search** — full-text query with the message detail panel | **Live** — messages streamed as they arrive |
| ![Search with detail panel](docs/screenshots/search-en-dark.png) | ![Live view](docs/screenshots/live-en-light.png) |
| **Sources** — every sending device, last seen, errors in 24 h | **Settings › Access** — Keycloak/OIDC, Active Directory, local accounts |
| ![Sources](docs/screenshots/sources-en-light.png) | ![Settings, Access tab](docs/screenshots/settings-en-dark.png) |
| **Ports** — network flows to open | **About** — version, license, update check |
| ![Ports page](docs/screenshots/ports-en-light.png) | ![About dialog](docs/screenshots/about-en-dark.png) |
| **French interface** — dashboard | **French interface** — search |
| ![Dashboard in French](docs/screenshots/dashboard-fr-light.png) | ![Search in French](docs/screenshots/search-fr-dark.png) |

More variants (each screen in both themes) are in [`docs/screenshots/`](docs/screenshots/).

## Features

- **Reception**: UDP and TCP (RFC 6587 octet counting or newline framing), RFC 5424 (structured data, BOM),
  RFC 3164/BSD (with or without host, year, milliseconds), ISO timestamps (ESXi, rsyslog RFC 3339). An unreadable
  frame is kept as `brut` (raw), never dropped; the original frame is always kept.
- **Storage**: SQLite (WAL) + FTS5 full-text index; retention in days (hourly purge in batches), set in the UI.
- **Search**: full text (words, "phrases", prefix*, AND/OR/NOT), host, application, source IP, severity, facility,
  time range; CSV export (formula injection neutralised).
- **Live view** (Server-Sent Events) with the same filters; **dashboard** (histogram by severity, top hosts and apps,
  rate); **sources** (last seen, errors in 24 h, silent sources).
- **Access**, configured in the UI (*Settings › Access*):
  - first-start wizard: an installation code printed in the container logs creates a local **break-glass admin**
    (password + TOTP);
  - **Keycloak / OpenID Connect** (authorization code + PKCE, id_token checked against JWKS, audience and issuer);
  - **Active Directory** (LDAPS or StartTLS, service account lookup, user bind, nested groups, disabled accounts
    refused);
  - roles **admin** / **lecture** (read-only) mapped from groups;
  - optional **SSO gateway**: a reverse proxy (Authelia, Authentik…) that sets a secret `X-Kyslog-Cle` header.
- **Hardening**: non-root, read-only root filesystem, `cap_drop: ALL`, signed HttpOnly SameSite=Strict session cookie,
  CSRF header, strict CSP, brute-force throttling (5 failures / 5 min / IP), secrets stored as 0600 files and never
  returned by the API, parameterised SQL only.
- **Light and dark themes**: follows the system theme at startup and live (no flash), *Auto / Light / Dark* choice in
  the user menu and on the sign-in page, remembered per browser; French and English interface.
- Measured: ~6 000 messages/s insert, full-text search ≈ 20 ms on 200 000 messages, ~40 MB RAM.

## Updates

kyslog is a regular Docker image (`ghcr.io/gregoryrochevirt/kyslog`, amd64 and arm64, tags `latest`, `X.Y`, `X.Y.Z`).
It checks the latest GitHub release at start-up and every 6 hours (`KYSLOG_DEPOT_MAJ`, empty disables it); *About
kyslog* (user menu) shows the result. To update, on the Docker host, in the `deploiement` folder:

```sh
docker compose pull && docker compose up -d     # data is kept (volume ./donnees)
```

Pin a version with `KYSLOG_VERSION=1.4.0` in `.env`, or let a tool such as Watchtower follow `latest`.

## Install (Docker Compose v2)

```sh
git clone https://github.com/gregoryrochevirt/kyslog.git
cd kyslog/deploiement
./installer.sh                 # or: ./installer.sh 10.0.0.5  (address your devices will send to)
```

`installer.sh` creates `.env` from `.env.exemple` (with the host IP), pulls the image, starts the stack, waits for the
health check and prints the URL and the **installation code**. Open `http://<host>:8080`, enter the code, scan the
TOTP QR code, choose the admin password. Then add Keycloak and/or Active Directory in *Settings › Access*.
Without the installer: copy `deploiement/docker-compose.yml` and `.env.exemple` (as `.env`) and run
`docker compose up -d`; the code is in `docker logs kyslog`. To build from source instead of pulling:
`./installer.sh --source`.

Settings (`deploiement/.env`):

| Variable | Default | Meaning |
|---|---|---|
| `KYSLOG_VERSION` | `latest` | image tag (`latest` or a fixed version such as `1.4.0`) |
| `KYSLOG_ADRESSE_ANNONCEE` | host IP | address shown in the UI and in the device configuration snippets |
| `KYSLOG_PORT_SYSLOG` | `514` | syslog port published on the host (UDP and TCP) |
| `KYSLOG_ECOUTE_HTTP` / `KYSLOG_PORT_HTTP` | `0.0.0.0` / `8080` | web UI bind address and port |
| `KYSLOG_DONNEES` | `./donnees` | data folder (SQLite database, `secrets/`) |
| `KYSLOG_RETENTION_JOURS` | `30` | initial retention (then changed in the UI) |
| `KYSLOG_LANGUE` | `en` | initial UI language, `en` or `fr` (then changed in *Settings*) |
| `KYSLOG_DEPOT_MAJ` | `gregoryrochevirt/kyslog` | GitHub `owner/repo` checked for updates (empty = no check) |
| `KYSLOG_CLE_PASSERELLE` | empty | secret header value of an SSO reverse proxy (empty = disabled) |

Put a TLS reverse proxy in front for access outside your LAN (the session cookie is `Secure` only over https).
Keycloak client: confidential, standard flow, redirect URI `<url>/auth/callback`, post-logout `<url>/`, a group
membership mapper to the `groups` claim.

## Sending logs

The *Settings* screen gives ready-to-paste commands (ESXi, MikroTik, Linux rsyslog, Windows). For a chatty device
prefer **TCP**: a raw UDP burst is limited by the host kernel buffer (`net.core.rmem_max`).

## Network ports

| From → to | Port | Protocol | Direction | Required | Encrypted |
|---|---|---|---|---|---|
| devices → kyslog host (syslog) | 514 (→ 5514 in the container) | UDP | inbound | yes (UDP or TCP) | no |
| devices → kyslog host (syslog) | 514 (→ 5514 in the container) | TCP | inbound | optional | no |
| reverse proxy / LAN browser → kyslog (UI + API) | 8080 | TCP | inbound | yes | no (put TLS in front) |
| browser → reverse proxy (UI) | 443 | TCP | inbound | recommended | yes |
| kyslog → OIDC provider | 443 | TCP | outbound | optional | yes |
| kyslog → AD domain controllers | 636 (LDAPS) / 389 (LDAP, StartTLS) | TCP | outbound | optional | yes / with StartTLS |
| kyslog → api.github.com (update check) | 443 | TCP | outbound | optional (`KYSLOG_DEPOT_MAJ=` disables it) | yes |
| Docker host → ghcr.io (image pull) | 443 | TCP | outbound | install / update | yes |

kyslog does not offer syslog over TLS (6514). Full table, deployment diagrams and ready-to-copy firewall rules:
[`docs/ports.en.md`](docs/ports.en.md) (French: [`docs/ports.md`](docs/ports.md), standalone page
[`docs/ports.html`](docs/ports.html)); the same page is in the UI under **Help › Ports**.

![Container behind a TLS reverse proxy with SSO](docs/images/ports-proxy-sso-en.svg)

## Development

```sh
cd site
python -m venv .venv && .venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest -q
KYSLOG_DONNEES=/tmp/kyslog KYSLOG_PORT_UDP=5514 KYSLOG_PORT_TCP=5514 .venv/bin/uvicorn app.main:app --port 8080
```

- `site/app/analyse.py` frame parser · `base.py` SQLite/FTS5 · `reception.py` UDP/TCP listeners, batch writer, live
  fan-out · `acces.py` authentication · `main.py` API · `static/` web UI.
- API contract: [`docs/api.md`](docs/api.md) (French).

## License

Copyright (C) 2026 Gregory Roche. kyslog is free software: you can redistribute it and/or modify it under the terms
of the GNU Affero General Public License as published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version. It is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; see [LICENSE](LICENSE). If you run a modified version for users over a network, the AGPL requires you to
offer them its source code.
