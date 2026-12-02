"""
Secure Cloud System against SQL Injection (CodeAlpha Task 2)

Security layers
  Layer 1 (Gatekeeper): input validation + SQL-injection pattern detection + rate limiting
  Layer 2 (Database)  : capability-code check + parameterized queries only
Data protection
  AES-256-GCM encrypts credentials and sensitive fields before they reach the DB
Capability code
  Signed, expiring token with a scope (e.g. "read:profile"). No valid capability = no DB access.
Lightweight
  Flask + SQLite, runs on a free tier (Render / PythonAnywhere / Railway)
"""
import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import time
from collections import defaultdict
from functools import wraps

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, jsonify, request

app = Flask(__name__)

# ------------------------------------------------------------------ keys
# In production set these as environment variables (never hardcode / commit them).
#   python -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())"
AES_KEY = base64.b64decode(os.environ.get("AES_KEY", base64.b64encode(os.urandom(32)).decode()))
CAP_SECRET = os.environ.get("CAP_SECRET", base64.b64encode(os.urandom(32)).decode()).encode()
assert len(AES_KEY) == 32, "AES_KEY must be 32 bytes (AES-256)"
DB_PATH = os.environ.get("DB_PATH", "secure.db")
CAP_TTL = 600  # capability lifetime in seconds


# ------------------------------------------------------------------ AES-256-GCM
def encrypt(plaintext: str) -> str:
    nonce = os.urandom(12)  # unique per encryption
    ct = AESGCM(AES_KEY).encrypt(nonce, plaintext.encode(), None)
    return base64.b64encode(nonce + ct).decode()


def decrypt(token: str) -> str:
    raw = base64.b64decode(token)
    return AESGCM(AES_KEY).decrypt(raw[:12], raw[12:], None).decode()


def blind_index(value: str) -> str:
    """Keyed hash so we can look up a user by username without storing it in plaintext."""
    return hmac.new(AES_KEY, value.lower().encode(), hashlib.sha256).hexdigest()


def hash_password(password: str, salt: bytes) -> str:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1).hex()


# ------------------------------------------------------------------ capability codes
def issue_capability(user_idx: str, scopes: list) -> str:
    payload = json.dumps({"u": user_idx, "s": scopes, "exp": int(time.time()) + CAP_TTL}).encode()
    body = base64.urlsafe_b64encode(payload).decode()
    sig = hmac.new(CAP_SECRET, body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def verify_capability(code: str, needed_scope: str):
    try:
        body, sig = code.split(".")
        expected = hmac.new(CAP_SECRET, body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        data = json.loads(base64.urlsafe_b64decode(body))
        if data["exp"] < time.time() or needed_scope not in data["s"]:
            return None
        return data
    except Exception:
        return None


# ------------------------------------------------------------------ LAYER 1: gatekeeper
SQLI_PATTERNS = re.compile(
    r"(--|;|/\*|\*/|\bunion\b|\bselect\b|\binsert\b|\bdrop\b|\bdelete\b|\bupdate\b|"
    r"\bor\b\s+\d+=\d+|\band\b\s+\d+=\d+|\bsleep\s*\(|\bxp_|\bexec\b|'|\")",
    re.IGNORECASE,
)
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,30}$")
EMAIL_RE = re.compile(r"^[\w.+-]+@[\w-]+\.[\w.-]+$")
_hits = defaultdict(list)


def layer1_gatekeeper(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        # rate limit: 30 requests/minute per IP
        ip, now = request.remote_addr, time.time()
        _hits[ip] = [t for t in _hits[ip] if now - t < 60] + [now]
        if len(_hits[ip]) > 30:
            return jsonify(error="rate limit exceeded"), 429

        data = request.get_json(silent=True) or {}
        for key, val in data.items():
            if key != "password" and isinstance(val, str) and SQLI_PATTERNS.search(val):
                app.logger.warning("SQLi attempt blocked from %s in field %s", ip, key)
                return jsonify(error="suspicious input blocked"), 400
        if "username" in data and not USERNAME_RE.match(str(data["username"])):
            return jsonify(error="username: 3-30 letters/digits/underscore only"), 400
        if "email" in data and not EMAIL_RE.match(str(data["email"])):
            return jsonify(error="invalid email"), 400
        return f(*args, **kwargs)
    return wrapper


# ------------------------------------------------------------------ LAYER 2: database
def db_execute(capability: str, scope: str, sql: str, params: tuple = ()):
    """The ONLY way to touch the database. Requires a valid capability and
    refuses any query that is not parameterized."""
    if scope != "register" and not verify_capability(capability, scope):
        raise PermissionError("invalid or expired capability")
    if re.search(r"['\"]", sql):  # literals are not allowed in SQL text
        raise ValueError("raw literals in SQL are forbidden; use ? placeholders")
    conn = sqlite3.connect(DB_PATH)
    try:
        cur = conn.execute(sql, params)  # parameters are sent separately from SQL text
        conn.commit()
        return cur.fetchall()
    finally:
        conn.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username_idx TEXT UNIQUE NOT NULL,   -- blind index
        username_enc TEXT NOT NULL,          -- AES-256-GCM
        email_enc TEXT NOT NULL,             -- AES-256-GCM
        salt TEXT NOT NULL,
        password_enc TEXT NOT NULL           -- scrypt hash, then AES-256-GCM
    )""")
    conn.commit()
    conn.close()


# ------------------------------------------------------------------ routes
@app.route("/register", methods=["POST"])
@layer1_gatekeeper
def register():
    d = request.get_json(silent=True) or {}
    username, email, password = d.get("username"), d.get("email"), d.get("password", "")
    if not (username and email and len(password) >= 8):
        return jsonify(error="username, email and password (min 8 chars) required"), 400
    salt = os.urandom(16)
    try:
        db_execute("", "register",
                   "INSERT INTO users(username_idx, username_enc, email_enc, salt, password_enc) "
                   "VALUES(?,?,?,?,?)",
                   (blind_index(username), encrypt(username), encrypt(email),
                    salt.hex(), encrypt(hash_password(password, salt))))
    except sqlite3.IntegrityError:
        return jsonify(error="username already exists"), 409
    return jsonify(message="registered"), 201


@app.route("/login", methods=["POST"])
@layer1_gatekeeper
def login():
    d = request.get_json(silent=True) or {}
    idx = blind_index(str(d.get("username", "")))
    # login needs a short-lived internal capability to read credentials
    internal = issue_capability(idx, ["read:credentials"])
    rows = db_execute(internal, "read:credentials",
                      "SELECT salt, password_enc FROM users WHERE username_idx = ?", (idx,))
    if not rows:
        return jsonify(error="invalid credentials"), 401
    salt, pw_enc = rows[0]
    ok = hmac.compare_digest(decrypt(pw_enc), hash_password(str(d.get("password", "")), bytes.fromhex(salt)))
    if not ok:
        return jsonify(error="invalid credentials"), 401
    return jsonify(capability=issue_capability(idx, ["read:profile"]), expires_in=CAP_TTL)


@app.route("/profile", methods=["GET"])
def profile():
    cap = request.headers.get("X-Capability", "")
    data = verify_capability(cap, "read:profile")
    if not data:
        return jsonify(error="capability code missing, invalid or expired"), 403
    rows = db_execute(cap, "read:profile",
                      "SELECT username_enc, email_enc FROM users WHERE username_idx = ?", (data["u"],))
    if not rows:
        return jsonify(error="not found"), 404
    return jsonify(username=decrypt(rows[0][0]), email=decrypt(rows[0][1]))


@app.route("/")
def index():
    return jsonify(
        service="Secure Cloud System against SQL Injection",
        status="running",
        endpoints={
            "GET /health": "Health check",
            "POST /register": "Register user (username, email, password)",
            "POST /login": "Authenticate and get capability token",
            "GET /profile": "Get decrypted profile (requires X-Capability header)",
        },
    )


@app.route("/health")
def health():
    return jsonify(status="ok")


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5001)))
