"""
Data Redundancy Removal System (CodeAlpha Task 1)

Pipeline for every incoming record:
  1. Clean / normalize
  2. Validate  -> invalid records are classified FALSE_POSITIVE
  3. Exact duplicate check (SHA-256 fingerprint)  -> REDUNDANT_EXACT
  4. Near duplicate check (fuzzy name match)      -> REDUNDANT_NEAR
  5. Otherwise append to DB                       -> UNIQUE_VERIFIED

SQLite is used as the "cloud database" stand-in. To go to the cloud, replace
the Database class with PostgreSQL (Supabase/RDS), MongoDB Atlas or Firebase;
the logic stays the same.
"""
import hashlib
import re
import sqlite3
from difflib import SequenceMatcher

EMAIL_RE = re.compile(r"^[\w.+-]+@[\w-]+\.[\w.-]+$")
NEAR_THRESHOLD = 0.90  # similarity above this = near duplicate

UNIQUE = "UNIQUE_VERIFIED"
EXACT = "REDUNDANT_EXACT"
NEAR = "REDUNDANT_NEAR"
FALSE_POS = "FALSE_POSITIVE"


# ---------- 1. Cleaning ----------
def normalize(record: dict) -> dict:
    name = re.sub(r"\s+", " ", str(record.get("name", ""))).strip().lower()
    email = str(record.get("email", "")).strip().lower()
    phone = re.sub(r"\D", "", str(record.get("phone", "")))[-10:]  # last 10 digits
    return {"name": name, "email": email, "phone": phone}


# ---------- 2. Validation ----------
def validate(rec: dict):
    if not rec["name"] or len(rec["name"]) < 2:
        return False, "name missing/too short"
    if not EMAIL_RE.match(rec["email"]):
        return False, "invalid email format"
    if len(rec["phone"]) != 10:
        return False, "phone must have 10 digits"
    return True, "ok"


# ---------- 3. Fingerprint ----------
def fingerprint(rec: dict) -> str:
    key = f'{rec["email"]}|{rec["phone"]}'
    return hashlib.sha256(key.encode()).hexdigest()


# ---------- Database layer ----------
class Database:
    def __init__(self, path="cloud_db.sqlite"):
        self.conn = sqlite3.connect(path)
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT UNIQUE NOT NULL,   -- DB-level duplicate guard
                name TEXT, email TEXT, phone TEXT
            );
            CREATE TABLE IF NOT EXISTS rejected_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                raw TEXT, classification TEXT, reason TEXT
            );
        """)

    def exists(self, fp):
        return self.conn.execute(
            "SELECT 1 FROM records WHERE fingerprint=?", (fp,)).fetchone() is not None

    def all_names(self):
        return self.conn.execute("SELECT name, email FROM records").fetchall()

    def insert(self, fp, rec):
        self.conn.execute(
            "INSERT INTO records(fingerprint,name,email,phone) VALUES(?,?,?,?)",
            (fp, rec["name"], rec["email"], rec["phone"]))
        self.conn.commit()

    def log_rejected(self, raw, cls, reason):
        self.conn.execute(
            "INSERT INTO rejected_log(raw,classification,reason) VALUES(?,?,?)",
            (str(raw), cls, reason))
        self.conn.commit()


# ---------- Main system ----------
class RedundancyRemover:
    def __init__(self, db: Database):
        self.db = db

    def process(self, raw: dict):
        rec = normalize(raw)

        ok, reason = validate(rec)
        if not ok:
            self.db.log_rejected(raw, FALSE_POS, reason)
            return FALSE_POS, reason

        fp = fingerprint(rec)
        if self.db.exists(fp):
            self.db.log_rejected(raw, EXACT, "same email+phone already stored")
            return EXACT, "exact duplicate"

        for name, email in self.db.all_names():
            score = SequenceMatcher(None, rec["name"], name).ratio()
            if score >= NEAR_THRESHOLD and email.split("@")[0] == rec["email"].split("@")[0]:
                self.db.log_rejected(raw, NEAR, f"similar to existing record ({score:.2f})")
                return NEAR, f"near duplicate of '{name}' ({score:.2f})"

        self.db.insert(fp, rec)
        return UNIQUE, "added to database"


if __name__ == "__main__":
    system = RedundancyRemover(Database(":memory:"))
    samples = [
        {"name": "Md Mahaboob", "email": "mahaboob@gmail.com", "phone": "8247746144"},
        {"name": "j.abhisek", "email": "abhisek@gmail.com", "phone": "9876543210"},  # exact (after cleaning)
        {"name": "priya", "email": "priya@yahoo.com", "phone": "9123456780"},     # near duplicate
        {"name": "sham kishor", "email": "sham.kishor@gmail.com", "phone": "9000000001"},          # unique
        {"name": "Anil", "email": "not-an-email", "phone": "123"},                         # false positive
    ]
    for s in samples:
        result, msg = system.process(s)
        print(f"{result:16} | {msg:40} | {s['name'].strip()}")
