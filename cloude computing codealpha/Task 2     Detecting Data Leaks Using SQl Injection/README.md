# SecureVault: Detecting & Preventing Data Leaks via SQL Injection

A lightweight, internet-accessible cloud system that protects user data from SQL injection (SQLi) attacks using **AES-256 encryption**, a **capability-code mechanism**, and a **double-layer security protocol**.

---

## Objectives

| # | Goal | How it is met |
|---|------|---------------|
| 1 | Secure user data against SQL injection | Parameterized queries, query whitelisting, input screening |
| 2 | Store credentials & sensitive info securely | AES-256-GCM field encryption, Argon2id password hashing |
| 3 | Control server/database access | Capability codes (signed, scoped, expiring, single-use) |
| 4 | Prevent leaks even if one layer fails | Double-layer protocol (Gateway layer + Database layer) |
| 5 | Accessible online, low system requirements | Small REST API, SQLite/PostgreSQL, Docker, free-tier cloud |

---

## Architecture

```
 Client (browser / app)
        │  HTTPS (TLS 1.2+)
        ▼
┌─────────────────────────────────────────────┐
│ LAYER 1: API GATEWAY                        │
│  • Input validation & SQLi pattern detection│
│  • Capability-code verification (HMAC)      │
│  • Rate limiting & IP lockout               │
│  • Audit logging / leak alerts              │
└─────────────────────────────────────────────┘
        │  only approved query IDs + parameters
        ▼
┌─────────────────────────────────────────────┐
│ LAYER 2: DATA ACCESS LAYER                  │
│  • Pre-defined parameterized queries only   │
│  • Least-privilege DB account               │
│  • AES-256-GCM encrypt/decrypt of fields    │
│  • Honeytoken (canary) records              │
└─────────────────────────────────────────────┘
        │
        ▼
   Encrypted Database (data at rest is ciphertext)
```

**Key idea:** even if an attacker bypasses Layer 1, Layer 2 never builds SQL from user text, and anything they manage to read is encrypted.

---

## Features

### 1. AES-256 Encryption
- Algorithm: **AES-256-GCM** (authenticated encryption, detects tampering)
- Unique random 96-bit nonce per field/record
- Encrypted fields: email, phone, address, API keys, any sensitive info
- Passwords are **not encrypted**; they are hashed with **Argon2id** (salted)
- Master key loaded from an environment variable / cloud secret manager, never stored in the DB or repository

### 2. Capability Code Mechanism
A capability code is a short-lived, signed token that grants permission to run **one specific, pre-approved query**.

```
capability = base64( payload ).HMAC_SHA256(payload, SERVER_SECRET)

payload = {
  "sub":   user_id,
  "query": "GET_PROFILE",        // whitelisted query ID, not raw SQL
  "scope": "read",
  "exp":   1735689600,           // short expiry (e.g., 60 seconds)
  "nonce": "random-128-bit"      // single use, replay protection
}
```

Rules enforced by the server:
- Clients send a **query ID + parameters**, never SQL text
- Code must have a valid signature, be unexpired, unused, and match the caller
- Used nonces are stored and rejected on replay
- Codes are scoped, so a "read profile" code cannot update or delete data

### 3. Double-Layer Security Protocol
| Layer | Role | If bypassed |
|-------|------|-------------|
| **Layer 1: Gateway** | Validates input, blocks SQLi patterns (`' OR 1=1`, `UNION SELECT`, `--`, `;`), checks capability code, rate-limits | Layer 2 still blocks injection |
| **Layer 2: Data Access** | Prepared statements only, least-privilege DB user, encrypted columns | Attacker sees only ciphertext |

### 4. Data Leak Detection
- **Honeytokens:** fake user rows with unique canary emails/keys; any read or appearance triggers an alert
- **Audit log:** every query ID, user, IP, and result size is recorded
- **Anomaly rules:** unusually large result sets, rapid repeated failures, or blocked injection patterns raise alerts and temporarily lock the source IP

### 5. Lightweight & Online
- Single small API service (Python/FastAPI or Node/Express)
- Runs on SQLite for tiny setups or PostgreSQL for production
- Docker image under ~150 MB, runs on 512 MB RAM
- Deployable on free tiers (Render, Railway, Fly.io, AWS Free Tier)
- Clients only need a browser or any HTTP client

---

## Suggested Tech Stack

| Component | Choice |
|-----------|--------|
| Backend | Python 3.11 + FastAPI |
| Database | PostgreSQL (or SQLite for demo) |
| Encryption | `cryptography` (AES-GCM) |
| Password hashing | `argon2-cffi` |
| Tokens | `hmac`, `hashlib`, `secrets` (stdlib) |
| Frontend | Simple HTML/JS or React |
| Deployment | Docker + HTTPS reverse proxy |

---

## Project Structure

```
securevault/
├── app/
│   ├── main.py              # API routes
│   ├── gateway.py           # Layer 1: validation, rate limit, SQLi screening
│   ├── capability.py        # Capability code create/verify
│   ├── crypto.py            # AES-256-GCM encrypt/decrypt
│   ├── queries.py           # Whitelisted parameterized queries (Layer 2)
│   ├── db.py                # DB connection (least-privilege user)
│   ├── honeytoken.py        # Canary records & alerts
│   └── audit.py             # Logging & anomaly detection
├── tests/
│   ├── test_sqli_blocked.py
│   ├── test_capability.py
│   └── test_crypto.py
├── Dockerfile
├── requirements.txt
├── .env.example
└── README.md
```

---

## Setup

```bash
# 1. Clone
git clone https://github.com/<your-username>/securevault.git
cd securevault

# 2. Install
pip install -r requirements.txt

# 3. Configure environment
cp .env.example .env
# Generate secrets:
python -c "import secrets; print(secrets.token_hex(32))"   # AES_KEY (64 hex chars = 256 bits)
python -c "import secrets; print(secrets.token_hex(32))"   # CAPABILITY_SECRET

# 4. Run
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

### `.env.example`
```
AES_KEY=<64-hex-char-key>
CAPABILITY_SECRET=<64-hex-char-secret>
DATABASE_URL=postgresql://app_user:password@localhost/securevault
CAPABILITY_TTL_SECONDS=60
RATE_LIMIT_PER_MINUTE=30
```

### Docker
```bash
docker build -t securevault .
docker run -p 8000:8000 --env-file .env securevault
```

---

## API Overview

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/register` | Create user (password hashed, sensitive fields encrypted) |
| POST | `/login` | Authenticate, returns session token |
| POST | `/capability` | Request a capability code for a whitelisted query |
| POST | `/query` | Execute query by ID using a valid capability code |
| GET | `/alerts` | View leak/injection alerts (admin only) |

Example:
```json
POST /query
{
  "capability": "<signed-code>",
  "query_id": "GET_PROFILE",
  "params": { "user_id": 42 }
}
```

---

## Testing Against SQL Injection

Run the automated tests in your **own** environment to confirm the defenses hold:

```bash
pytest tests/
```

Tests should verify that:
- Injection strings in any field are rejected or treated as plain data
- Requests with expired, forged, reused, or wrongly scoped capability codes fail
- Raw database dumps contain only AES-GCM ciphertext
- Accessing a honeytoken record raises an alert

> Only test systems you own or have written permission to test.

---

## Security Checklist

- [ ] HTTPS enforced (TLS 1.2+)
- [ ] No string-concatenated SQL anywhere in the codebase
- [ ] DB account has only SELECT/INSERT/UPDATE on required tables (no DROP, no admin)
- [ ] Keys stored in environment or secret manager, rotated periodically
- [ ] Generic error messages (no SQL errors exposed to clients)
- [ ] Rate limiting and lockout enabled
- [ ] Dependencies kept updated
- [ ] Backups encrypted

---

## Limitations & Future Work

- Key rotation tooling and envelope encryption (KMS integration)
- ML-based anomaly detection for query patterns
- Multi-factor authentication
- Web dashboard for alerts and audit trails

---

## License

MIT License. Free to use for learning and defensive security research.
