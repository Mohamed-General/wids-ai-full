# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| main (latest commit) | yes |
| older tags | no |

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

1. Email the maintainer with: affected file/route, reproduction steps, impact.
2. Allow up to 7 days for an initial response.
3. Do not test against networks or devices you do not own.

## Scope

In scope:

- The API (`src/backend`), the detection engine (`src/detection`), the
  dashboard (`dashboard/`), and the scripts in `scripts/`.
- Secrets handling, alert spoofing, injection through alert fields, and
  denial of service against the local API.

Out of scope:

- Attacks against third-party Wi-Fi networks (this project is passive).
- Issues in the AWID3 dataset itself.
- Missing hardening on a machine the operator exposed to the internet.

## Handling secrets

- Telegram token and chat id live in `/etc/default/wids` (mode `600`) or in
  environment variables. They are never committed and never logged.
- `.env`, `kaggle.json`, `*.db`, captures and model binaries are git-ignored.
- If a token leaks: revoke it at the provider, issue a new one, restart the
  service.

## Deployment hardening

- Bind the API to `127.0.0.1` unless a reverse proxy with TLS and auth fronts it.
- Keep `X-WIDS-Token` set for `/api/control/*` endpoints.
- Run the sensor as a dedicated user with only `CAP_NET_RAW`/`CAP_NET_ADMIN`.
- Treat every alert field as untrusted input: it reaches SQLite, the dashboard
  and Telegram, and is escaped at each boundary.

## Safe harbour

Security research is welcome when it targets your own deployment and data.
Activity against networks you do not own is not authorised by this project.


