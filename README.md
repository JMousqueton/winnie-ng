# HoneyNet — Distributed Honeypot Central Server

Central server for a distributed honeypot system. Receives encrypted,
authenticated log events from remote nodes via gRPC (mTLS), stores them
in SQLite, and exposes a web dashboard with a REST management API.

## Stack

| Concern | Choice |
|---|---|
| Language | Python 3.12+ |
| Web framework | FastAPI + asyncio (uvicorn) |
| Database | SQLite via SQLAlchemy async + Alembic |
| Transport security | mTLS — every node must present a cert signed by the internal CA |
| CA | Pure Python internal CA (PyCA `cryptography` library) |
| Log ingestion | gRPC only (Protobuf) |
| Frontend | Jinja2 + Bootstrap 5 dark + Font Awesome 6 + HTMX (all CDN) |
| Auth | Session-based login + TOTP MFA (`pyotp`) |
| Deployment | Native Python process + systemd, or Docker |

## Quick Start

```bash
# 1. Clone and enter the repo
cd winnie-ng

# 2. Run the installer (requires Python 3.12+)
bash install.sh          # run as root to also install the systemd unit

# 3. Configure — copy the example and edit at minimum the secrets
cp .env.example .env
nano .env                # set CA_KEY_PASS, MANAGEMENT_API_KEY, DASHBOARD_PASSWORD, SESSION_SECRET

# 4. (Optional) Enable MFA
python -c "import pyotp; print(pyotp.random_base32())"   # generate a TOTP secret
# → paste the output as TOTP_SECRET in .env
# → after start, visit http://localhost:8000/setup-mfa to scan the QR code

# 5a. Start via systemd (if installed as root)
systemctl start honeypot-server

# 5b. Or start manually
source venv/bin/activate
python -m server.main
```

The dashboard is available at **http://localhost:8000**.
API docs at **http://localhost:8000/api/docs**.

## Directory Layout

```
winnie-ng/
├── install.sh                  # venv + deps + migrations + CA + systemd
├── Makefile                    # make up / migrate / gen-proto / revoke …
├── requirements.txt
├── .env.example
├── alembic.ini
├── server/
│   ├── main.py                 # FastAPI factory + gRPC startup
│   ├── config.py               # pydantic-settings (reads .env)
│   ├── logger.py               # structlog JSON logger
│   ├── cert_manager.py         # issue() / revoke() helpers
│   ├── ca/
│   │   ├── authority.py        # CertificateAuthority class
│   │   └── bootstrap.py        # Idempotent startup CA init
│   ├── db/
│   │   ├── models.py           # Node / Event / IssuedCert ORM
│   │   ├── session.py          # Async engine + session factory
│   │   └── migrations/         # Alembic env + versions
│   ├── api/
│   │   ├── auth.py             # API key + registration token auth
│   │   ├── ca.py               # GET /api/v1/ca/root.crt + crl.der
│   │   ├── nodes.py            # Node CRUD + cert issuance/revocation
│   │   ├── events.py           # Event query + stats
│   │   ├── reg_tokens.py       # One-time registration token CRUD
│   │   └── health.py           # /healthz + /readyz
│   ├── grpc/
│   │   ├── honeypot.proto      # Protobuf schema
│   │   └── service.py          # Async gRPC servicer
│   └── dashboard/
│       ├── routes.py           # Dashboard pages + login/MFA/logout routes
│       ├── session_auth.py     # Session auth + TOTP helpers
│       └── templates/
│           ├── base.html
│           ├── login.html
│           ├── mfa.html
│           ├── setup_mfa.html
│           ├── overview.html
│           ├── events.html
│           ├── nodes.html
│           └── intel.html
└── nodes/
    └── telnet/                 # Telnet honeypot node (standalone)
```

## Environment Variables

Copy `.env.example` to `.env` and edit. Variables marked **required** must be
set before first start.

| Variable | Default | Description |
|---|---|---|
| `HOST` | `0.0.0.0` | Bind address |
| `HTTP_PORT` | `8000` | HTTP port |
| `GRPC_PORT` | `50051` | gRPC mTLS port |
| `LOG_LEVEL` | `INFO` | `DEBUG` / `INFO` / `WARNING` / `ERROR` |
| `HTTPS_ONLY` | `false` | Set `true` behind a TLS-terminating proxy |
| `DB_PATH` | `./data/honeypot.db` | SQLite database path |
| `MANAGEMENT_API_KEY` | — | **Required in prod** — `X-Api-Key` for REST API |
| `DASHBOARD_USER` | `admin` | Dashboard login username |
| `DASHBOARD_PASSWORD` | — | **Required in prod** — dashboard password |
| `SESSION_SECRET` | — | **Required when `DASHBOARD_PASSWORD` is set** — signs session cookies |
| `TOTP_SECRET` | — | Base32 TOTP secret. Empty = MFA disabled |
| `CA_KEY_PASS` | — | **Required** — encrypts CA + server keys on disk. Set once, never change |
| `CA_CERT_PATH` | `./data/ca/root_ca.crt` | Root CA certificate |
| `CA_KEY_PATH` | `./data/ca/root_ca.key` | Root CA private key (encrypted) |
| `SERVER_CERT_PATH` | `./data/ca/server.crt` | Server TLS certificate |
| `SERVER_KEY_PATH` | `./data/ca/server.key` | Server TLS private key (encrypted) |
| `SERVER_CERT_VALIDITY_DAYS` | `825` | Server TLS cert validity in days |
| `GEO_API_URL` | `https://ip-api.com/json` | Geo enrichment API (public IPs only) |
| `GEO_TIMEOUT_SECONDS` | `2` | Geo API request timeout |

> **Warning — `CA_KEY_PASS`:** this passphrase encrypts the CA root key and
> server key on disk. If you change it after first boot the server will fail to
> start and recovery requires deleting all CA files and re-registering every node.

## Dashboard Authentication

The dashboard uses a session-based login flow with optional TOTP MFA.

```
GET /login   →  username + password form
POST /login  →  validates credentials → redirects to /mfa (if MFA enabled) or dashboard
GET /mfa     →  6-digit TOTP code form (auto-submits on 6th digit)
POST /mfa    →  validates code → sets session cookie → redirects to dashboard
GET /logout  →  clears session → redirects to /login
GET /setup-mfa  →  QR code + manual secret for authenticator app setup
```

Rate limiting: **5 attempts per IP per 60 seconds** on all auth endpoints.

To enable MFA:
```bash
# Generate a secret
python -c "import pyotp; print(pyotp.random_base32())"
# Add to .env: TOTP_SECRET=<output>
# Restart, then visit /setup-mfa and scan the QR code with your authenticator app
```

## REST API

Protected by `X-Api-Key` header (set via `MANAGEMENT_API_KEY`).

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/healthz` | public | Liveness check |
| `GET` | `/readyz` | public | Readiness check |
| `GET` | `/api/v1/ca/root.crt` | public | Root CA certificate (PEM) |
| `GET` | `/api/v1/ca/crl.der` | public | Certificate Revocation List (DER) |
| `POST` | `/api/v1/nodes` | API key or reg token | Register node — returns cert + key PEM |
| `GET` | `/api/v1/nodes` | API key | List all nodes |
| `GET` | `/api/v1/nodes/{id}` | API key | Node detail |
| `POST` | `/api/v1/nodes/{id}/approve` | API key | Approve a PENDING node |
| `DELETE` | `/api/v1/nodes/{id}` | API key | Revoke node certificate |
| `GET` | `/api/v1/events` | API key | Paginated events (filterable) |
| `GET` | `/api/v1/events/stats` | API key | Aggregated statistics |
| `GET` | `/api/v1/events/{id}` | API key | Event detail |
| `POST` | `/api/v1/reg-tokens` | API key | Create one-time registration token |
| `GET` | `/api/v1/reg-tokens` | API key | List pending registration tokens |
| `DELETE` | `/api/v1/reg-tokens/{id}` | API key | Delete a registration token |

Full interactive docs: **http://localhost:8000/api/docs**

## gRPC

Nodes connect to `GRPC_PORT` (default `50051`) using mTLS. Each node must
present a certificate signed by the internal CA.

Generate Python stubs after cloning:
```bash
make gen-proto
```

## Onboarding a Remote Node

```bash
# 1. Create a one-time registration token (from the dashboard or API)
curl -X POST http://SERVER:8000/api/v1/reg-tokens \
  -H "X-Api-Key: $MANAGEMENT_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"label":"telnet-paris-01","ttl_hours":24}'
# → { "token": "wnreg_...", ... }

# 2. On the node machine — set the token in the node's .env
#    NODE_REG=wnreg_...
#    SERVER_URL=http://SERVER:8000
#    GRPC_HOST=SERVER

# 3. Start the node (it self-registers on first boot and downloads its cert)
cd nodes/telnet && docker compose up -d

# 4. Approve the node from the dashboard or API
curl -X POST http://SERVER:8000/api/v1/nodes/<node-id>/approve \
  -H "X-Api-Key: $MANAGEMENT_API_KEY"
```

## Makefile Targets

```
make install      # First-time setup (venv, deps, migrations, systemd)
make up           # Start the server
make down         # Stop the systemd service
make logs         # Follow journald logs
make migrate      # Run Alembic migrations
make gen-proto    # Regenerate gRPC Python stubs from honeypot.proto
make revoke NODE=<uuid>  # Revoke a node by ID
```
