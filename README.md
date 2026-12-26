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
**source** — from an NSX/Clarity-style web interface (light or dark theme) in **English or French**, chosen by each
browser. Its administration (first-start wizard, access, audit, configuration, alerts, updates) follows the same
common model as the other apps of the suite.

Authors: Gregory Roche and Claude Code. License: [AGPL-3.0-or-later](LICENSE).

## Screenshots

Taken from a local demo instance (sample hosts under `example.com`, documentation addresses from RFC 5737).
Light and dark themes follow the system setting; the interface is available in English and French.

| Dashboard — messages by severity, top hosts and apps | Dashboard (dark theme) |
|---|---|
| ![Dashboard, light theme](docs/screenshots/dashboard-en-light.png) | ![Dashboard, dark theme](docs/screenshots/dashboard-en-dark.png) |
| **Search** — full-text query with the message detail panel | **Live** — messages streamed as they arrive |
| ![Search with detail panel](docs/screenshots/search-en-dark.png) | ![Live view](docs/screenshots/live-en-light.png) |
| **Sources** — every sending device, last seen, errors in 24 h | **Settings** — retention, alert rules, device snippets |
| ![Sources](docs/screenshots/sources-en-light.png) | ![Settings](docs/screenshots/settings-en-dark.png) |
| **First start** — enrolment code, admin account, optional TOTP | **Access & security** — Keycloak, Active Directory, local accounts, API tokens |
| ![First-start wizard](docs/screenshots/first-start-en-light.png) | ![Access and security](docs/screenshots/access-en-dark.png) |
| **Ports** — network flows to open | **About** — version, license, update check |
| ![Ports page](docs/screenshots/ports-en-light.png) | ![About page](docs/screenshots/about-en-dark.png) |
| **French interface** — dashboard | **French interface** — access & security |
| ![Dashboard in French](docs/screenshots/dashboard-fr-light.png) | ![Access and security in French](docs/screenshots/access-fr-dark.png) |

More variants (each screen in both themes and both languages) are in [`docs/screenshots/`](docs/screenshots/).

## Features

- **Reception**: UDP and TCP (RFC 6587 octet counting or newline framing), RFC 5424 (structured data, BOM),
  RFC 3164/BSD (with or without host, year, milliseconds), ISO timestamps (ESXi, rsyslog RFC 3339). An unreadable
  frame is kept as `brut` (raw), never dropped; the original frame is always kept.
- **Storage**: SQLite (WAL) + FTS5 full-text index; retention in days (hourly purge in batches), set in the UI.
- **Search**: full text (words, "phrases", prefix*, AND/OR/NOT), host, application, source IP, severity, facility,
  time range; CSV export (formula injection neutralised).
- **Live view** (Server-Sent Events) with the same filters; **dashboard** (histogram by severity, top hosts and apps,
  rate); **sources** (last seen, errors in 24 h, silent sources).
- **Administration** menu, same order and pages in every app of the suite: *Access & security*, *Settings*,
  *System*, *Updates*, *Configuration*, *Alerts*, *Audit log*, *Ports*; *About* in the sidebar footer and in the user
  menu (*My account*, *Language*, *Theme*, *About*, *Sign out*).
- **First start**: an **enrolment code** (`XXXX-XXXX-XXXX-XXXX`, printed in the container logs) opens a wizard:
  administrator account (default `kyslog-admin`), **optional TOTP** (QR code and secret shown together), optional
  Keycloak / Active Directory, summary. No wizard when `KYSLOG_ADMIN_PASSWORD_FILE` provides the password.
- **Access & security**:
  - **local accounts** (always active, break-glass), one role each, TOTP optional per account and enrolled at the
    next sign-in when required; two-step sign-in (password, then the code when TOTP is on);
  - **Keycloak / OpenID Connect** (authorization code + PKCE, id_token checked against JWKS, audience and issuer);
  - **Active Directory** (LDAPS or StartTLS, service account lookup, user bind, nested groups, disabled accounts
    refused);
  - roles **reader** ⊂ **operator** ⊂ **admin** mapped from groups;
  - **API tokens** (`Authorization: Bearer kyslog_…`, role and expiry, shown once);
  - optional **SSO gateway**: a reverse proxy (Authelia, Authentik…) that sets a secret `X-Kyslog-Cle` header;
  - destructive actions ask for the password (or TOTP code) again.
- **Audit log**: every sign-in and change, hash-chained (SHA-256) with a *Verify the chain* button.
- **Configuration**: YAML export (secrets left out, or encrypted with a passphrase), import with a field-by-field
  preview, revisions and one-click revert.
- **Alerts**: severe messages, silent sources and rejected frames checked every minute (rules in *Settings*), sent by
  e-mail (SMTP relay, Gmail, Microsoft 365 / Outlook.com with OAuth 2.0), optional daily report.
- **Updates**: release check from GitHub (default), GitLab or an HTTP server, or none.
- **Hardening**: non-root, read-only root filesystem, `cap_drop: ALL`, signed HttpOnly SameSite=Strict session cookie,
  CSRF header, strict CSP, brute-force throttling (5 failures / 5 min / IP), secrets stored as 0600 files and never
  returned by the API, parameterised SQL only.
- **Light and dark themes, English and French**: theme and language follow the browser at first visit (no flash),
  then the *Automatic / Light / Dark* and *Français / English* choices of the user menu and sign-in page, remembered
  per browser (not a server setting).
- Measured: ~6 000 messages/s insert, full-text search ≈ 20 ms on 200 000 messages, ~40 MB RAM.

## Updates

kyslog is a regular Docker image (`ghcr.io/gregoryrochevirt/kyslog`, amd64 and arm64, tags `latest`, `X.Y`, `X.Y.Z`).
It checks the latest release at start-up and every 6 hours — GitHub by default (`KYSLOG_DEPOT_MAJ`), or GitLab, an
HTTP server or nothing, chosen in *Administration › Updates*; *About* shows the result. To update, on the Docker host, in the `deploiement` folder:

```sh
docker compose pull && docker compose up -d     # data is kept (volume ./donnees)
```

Pin a version with `KYSLOG_VERSION=1.5.0` in `.env`, or let a tool such as Watchtower follow `latest`.

## Install (Docker Compose v2)

```sh
git clone https://github.com/gregoryrochevirt/kyslog.git
cd kyslog/deploiement
./installer.sh                 # or: ./installer.sh 10.0.0.5  (address your devices will send to)
```

`installer.sh` creates `.env` from `.env.exemple` (with the host IP), pulls the image, starts the stack, waits for the
health check and prints the URL and the **enrolment code**. Open `http://<host>:8080`, enter the code, choose the
administrator password, scan the TOTP QR code (or untick *two-factor authentication*), optionally connect Keycloak or
Active Directory. Without the installer: copy `deploiement/docker-compose.yml` and `.env.exemple` (as `.env`) and run
`docker compose up -d`; the code is in `docker logs kyslog` (line *Code d'enrôlement / Enrolment code*).

Container console (break-glass):

```sh
docker exec kyslog kyslog-ctl enroll-code [--new]   # show (or renew) the enrolment code
docker exec kyslog kyslog-ctl reset-admin           # lost password: removes local admin accounts, new code, wizard again
docker exec kyslog kyslog-ctl version
```
 To build from source instead of pulling:
`./installer.sh --source`.

Settings (`deploiement/.env`):

| Variable | Default | Meaning |
|---|---|---|
| `KYSLOG_VERSION` | `latest` | image tag (`latest` or a fixed version such as `1.5.0`) |
| `KYSLOG_ADRESSE_ANNONCEE` | host IP | address shown in the UI and in the device configuration snippets |
| `KYSLOG_PORT_SYSLOG` | `514` | syslog port published on the host (UDP and TCP) |
| `KYSLOG_ECOUTE_HTTP` / `KYSLOG_PORT_HTTP` | `0.0.0.0` / `8080` | web UI bind address and port |
| `KYSLOG_DONNEES` | `./donnees` | data folder (SQLite database, `secrets/`) |
| `KYSLOG_RETENTION_JOURS` | `30` | initial retention (then changed in the UI) |
| `KYSLOG_ADMIN_USER` | `kyslog-admin` | administrator account suggested by the wizard |
| `KYSLOG_ADMIN_PASSWORD_FILE` | empty | file (Docker secret) holding the admin password: account created at start, no wizard |
| `KYSLOG_ADMIN_TOTP` | `false` | with the password file: ask for the TOTP QR code at the first sign-in |
| `KYSLOG_DEPOT_MAJ` | `gregoryrochevirt/kyslog` | default GitHub `owner/repo` checked for updates (source changeable in *Updates*) |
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
| kyslog → api.github.com (update check) | 443 | TCP | outbound | optional (*Updates › Source*) | yes |
| kyslog → SMTP server (alerts) | 587 / 465 / 25 | TCP | outbound | optional | STARTTLS / TLS |
| kyslog → login.microsoftonline.com (OAuth 2.0 mail) | 443 | TCP | outbound | Microsoft 365 / Outlook.com only | yes |
| Docker host → ghcr.io (image pull) | 443 | TCP | outbound | install / update | yes |

kyslog does not offer syslog over TLS (6514). Full table, deployment diagrams and ready-to-copy firewall rules:
[`docs/ports.en.md`](docs/ports.en.md) (French: [`docs/ports.md`](docs/ports.md), standalone page
[`docs/ports.html`](docs/ports.html)); the same page is in the UI under **Administration › Ports**.

![Container behind a TLS reverse proxy with SSO](docs/images/ports-proxy-sso-en.svg)

## Development

```sh
cd site
python -m venv .venv && .venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest -q
KYSLOG_DONNEES=/tmp/kyslog KYSLOG_PORT_UDP=5514 KYSLOG_PORT_TCP=5514 .venv/bin/uvicorn app.main:app --port 8080
```

- `site/app/analyse.py` frame parser · `base.py` SQLite/FTS5 · `reception.py` UDP/TCP listeners, batch writer, live
  fan-out · `main.py` kyslog API · `socle/` common administration (access, audit, configuration, alerts, updates,
  system) · `static/` web UI (`static/socle/` common screens).
- API: versioned under `/api/v1/`; the 1.x paths (`/api/sante`, `/api/reglages`, `/api/acces/*`…) still answer
  during 1.5 with a `Deprecation: true` header. Contract: [`docs/api.md`](docs/api.md) (French).
- Reusing the common administration module in another app: [`docs/socle.md`](docs/socle.md) (French).

## License

Copyright (C) 2026 Gregory Roche. kyslog is free software: you can redistribute it and/or modify it under the terms
of the GNU Affero General Public License as published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version. It is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; see [LICENSE](LICENSE). If you run a modified version for users over a network, the AGPL requires you to
offer them its source code.
