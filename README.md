# Token Swap

**Self-hosted API-key-to-token exchange built with Flask and SQLite—swap OpenAI, Anthropic, or Gemini keys for platform credits with Fernet encryption at rest and zero external infrastructure.**

[![Release](https://img.shields.io/github/v/release/Osaka-Research/token-swap)](https://github.com/Osaka-Research/token-swap/releases)
[![Stars](https://img.shields.io/github/stars/Osaka-Research/token-swap?style=flat)](https://github.com/Osaka-Research/token-swap/stargazers)
[![Flask](https://img.shields.io/badge/Flask-3.0%2B-000000?logo=flask)](https://flask.palletsprojects.com/)
[![Storage](https://img.shields.io/badge/Storage-SQLite%20%2B%20Fernet-003B57?logo=sqlite)](https://www.sqlite.org/)

```mermaid
flowchart LR
    U[User / Browser UI] -->|POST /api/keys/submit| API[Flask Server :8421]
    API -->|1. Prefix & SHA-256 dedup| DB[(SQLite: swap.db)]
    API -->|2. Live check /v1/models| P[OpenAI / Anthropic / Google]
    P -->|200 OK or 401 Rejected| API
    API -->|3. Encrypt with .fernet.key| K[Fernet Encrypted Store]
    API -->|4. Credit TOKENS_PER_KEY| L[Transactions Ledger]
```

[Quick Start](#quick-start) · [Why Token Swap](#why-token-swap) · [Features](#features) · [How It Works](#how-it-works) · [API & Configuration](#api--configuration)

---

## Why Token Swap

Granting platform credits in exchange for LLM API keys usually requires stitching together auth, provider verification, secret encryption, and an audit ledger. Token Swap ships the entire flow in two Python dependencies (`flask` and `cryptography`) and a single SQLite database—no Redis, Postgres, or external KMS needed to get started.

| Capability | Token Swap | Custom Billing + KMS Stack | Ad-hoc Key Collection Scripts |
| :--- | :--- | :--- | :--- |
| **Dependencies** | 2 Python packages (`flask`, `cryptography`) | Managed DB, KMS, payment gateway | Varied |
| **At-rest key security** | Auto-generated `.fernet.key` (`0600`) + Fernet cipher | Cloud KMS setup required | Often plaintext |
| **Duplicate protection** | SHA-256 `key_hash` unique constraint | Manual implementation | Usually missing |
| **Live key check** | Live `/v1/models` check (OpenAI & Anthropic) | Manual provider integration | Format-only or none |
| **Credit / debit ledger** | Built-in `transactions` table + `/api/spend` | Separate ledger service | None |

---

## Features

- **Live Provider Verification (`6s` timeout):** Checks OpenAI (`sk-`) and Anthropic (`sk-ant-`) keys directly against `/v1/models`, rejecting `401` responses while gracefully falling back to `format-only` on transient network errors or Google/Gemini keys.
- **Encrypted Key Vault at Rest:** Generates a local `.fernet.key` with `0600` permissions on first launch and encrypts every submitted key via `cryptography.fernet.Fernet` before storing it in SQLite.
- **One-Time Redemption Guarantee:** Hashes each submitted key with SHA-256 (`key_hash UNIQUE`) so a key can never be credited twice across accounts.
- **Built-in Token Ledger & Spend API:** Tracks every credit (`TOKENS_PER_KEY`, default `5000`) and debit in `transactions`, enforcing balance checks (`HTTP 402` on insufficient funds) via `POST /api/spend`.
- **Single-Page Mobile-First UI:** Served directly at `/` (`templates/index.html`) with account registration/login, swap flow, masked key list (`····last4` + verification badge), and transaction history.

---

## Quick Start

**1. Clone and install dependencies**

```bash
git clone https://github.com/Osaka-Research/token-swap.git
cd token-swap
pip install -r requirements.txt
```

**2. Start the server**

```bash
python app.py
```

**3. Verify the running service**

Open `http://127.0.0.1:8421` in your browser, or run a quick API check:

```bash
curl -s http://127.0.0.1:8421/api/me
```

Expected output:

```json
{"logged_in":false}
```

---

## How It Works

1. **Authenticate:** Users register (`POST /api/register`, password >= 8 chars, hashed with Werkzeug) or log in (`POST /api/login`) using cookie-backed Flask sessions.
2. **Validate & Deduplicate:** On `POST /api/keys/submit`, `app.py` checks key length (`>= 12`), provider prefix, and uniqueness against `api_keys.key_hash` (SHA-256), returning `409` if already redeemed.
3. **Verify Live:** `validate_key_live()` queries the provider's `/v1/models` endpoint (OpenAI and Anthropic). A `401` aborts the swap (`400`); `200` marks the key `live-verified`; unreachable endpoints or Google keys record `format-only`.
4. **Encrypt & Credit:** The key is encrypted with `Fernet`, saved alongside its `last4` characters, and the user's `token_balance` is incremented by `TOKENS_PER_KEY` with a corresponding `credit` row in `transactions`.
5. **Spend Credits:** Downstream services or features call `POST /api/spend` with `amount` and `reason` to debit `token_balance` atomically in SQLite.

### Project Structure

```text
token-swap/
├── app.py                # Flask app, SQLite schema, live key validation & REST API
├── requirements.txt      # flask>=3.0, cryptography>=42.0
└── templates/
    └── index.html        # Dark-themed responsive UI (auth, swap box, keys, ledger)
```

> Note: `swap.db` and `.fernet.key` are created automatically in the project root on first run and excluded via `.gitignore`.

---

## API & Configuration

### Environment Variables

| Name | Default | Description |
| :--- | :--- | :--- |
| `TOKENS_PER_KEY` | `5000` | Number of platform tokens credited per redeemed API key. |
| `FLASK_SECRET_KEY` | Random 32-byte hex | Session signing key; set a persistent secret in production so sessions survive restarts. |

### Supported Providers

| Provider ID | Label | Required Prefix | Live Verification Method |
| :--- | :--- | :--- | :--- |
| `openai` | OpenAI | `sk-` | `GET https://api.openai.com/v1/models` (`Bearer` token) |
| `anthropic` | Anthropic | `sk-ant-` | `GET https://api.anthropic.com/v1/models` (`x-api-key`) |
| `google` | Google / Gemini | None | Format check (`>= 12` chars, recorded as `format-only`) |

### HTTP Endpoints

| Method & Path | Auth | Payload / Query | Description |
| :--- | :--- | :--- | :--- |
| `GET /` | No | — | Serves the web UI (`templates/index.html`). |
| `POST /api/register` | No | `{"email", "password"}` | Creates user account (min 8-char password) and starts session. |
| `POST /api/login` | No | `{"email", "password"}` | Authenticates user and starts session. |
| `POST /api/logout` | No | — | Clears the active session. |
| `GET /api/me` | No | — | Returns session status, email, and `token_balance`. |
| `POST /api/keys/submit` | Yes | `{"provider", "api_key"}` | Validates, encrypts, and redeems an API key for tokens. |
| `GET /api/keys` | Yes | — | Lists redeemed keys (`provider`, `last4`, `validated`, `credited_tokens`, `created_at`). |
| `POST /api/spend` | Yes | `{"amount", "reason"}` | Debits `token_balance` (returns `402` if insufficient) and logs transaction. |
| `GET /api/transactions` | Yes | — | Returns up to 100 most recent `credit`/`debit` ledger entries. |

---

## Contributing

Issues and pull requests are welcome—especially additional live provider verifiers, rate limiting, and deployment configs.

If this saved you time, consider starring the repo so others can find it.
