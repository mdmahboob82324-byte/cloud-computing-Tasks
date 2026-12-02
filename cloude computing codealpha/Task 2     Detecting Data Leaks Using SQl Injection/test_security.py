"""Run: python test_security.py  -- demonstrates normal use and attack attempts."""
import os, sqlite3
os.environ["DB_PATH"] = "test.db"
if os.path.exists("test.db"): os.remove("test.db")
from app import app
c = app.test_client()

def show(title, r): print(f"{title:42} -> {r.status_code} {r.get_json()}")

show("1. Register normal user", c.post("/register", json={"username": "boos", "email": "boos@mail.com", "password": "StrongPass1"}))
show("2. Login (correct password)", r := c.post("/login", json={"username": "boos", "password": "StrongPass1"}))
cap = r.get_json()["capability"]
show("3. Profile WITH capability code", c.get("/profile", headers={"X-Capability": cap}))
show("4. Profile WITHOUT capability", c.get("/profile"))
show("5. Profile with forged capability", c.get("/profile", headers={"X-Capability": cap[:-4] + "abcd"}))
show("6. SQLi login: ' OR 1=1 --", c.post("/login", json={"username": "admin' OR 1=1 --", "password": "x"}))
show("7. SQLi register: DROP TABLE", c.post("/register", json={"username": "a'; DROP TABLE users;--", "email": "a@b.com", "password": "12345678"}))
show("8. Wrong password", c.post("/login", json={"username": "boos", "password": "wrong"}))

raw = sqlite3.connect("test.db").execute("SELECT username_enc, email_enc, password_enc FROM users").fetchone()
print("\nWhat is actually stored in the DB (encrypted):")
for name, v in zip(["username_enc", "email_enc", "password_enc"], raw): print(f"  {name}: {v[:50]}...")
