"""SQLite persistence. All runtime values use bound parameters."""
import sqlite3
from pathlib import Path
from contextlib import contextmanager
from hashlib import pbkdf2_hmac,sha256
from hmac import compare_digest
import secrets,time

ITERATIONS=600_000
def hash_password(password,salt=None):
    salt=salt or secrets.token_bytes(16)
    return salt.hex()+":"+pbkdf2_hmac("sha256",password.encode(),salt,ITERATIONS).hex()

def check_password(password,stored):
    return compare_digest(hash_password(password,bytes.fromhex(stored.split(":")[0])),stored)

def token_hash(token):return sha256(token.encode()).hexdigest()

@contextmanager
def connection(path):
    db=sqlite3.connect(path,timeout=5)
    db.row_factory=sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    try:
        with db:yield db
    finally:db.close()

def initialize(path):
    Path(path).parent.mkdir(parents=True,exist_ok=True)
    with connection(path) as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','analyst')));
        CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),expires REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY,owner_id INTEGER NOT NULL REFERENCES users(id),title TEXT NOT NULL,
          description TEXT NOT NULL,severity TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'open',created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,actor TEXT NOT NULL,action TEXT NOT NULL,subject TEXT NOT NULL,at REAL NOT NULL);
        """)

def add_user(path,username,password,role="analyst"):
    if not 3<=len(username)<=64 or not username.isascii() or not username.replace("_","").replace("-","").isalnum():
        raise ValueError("username must be 3–64 ASCII letters, numbers, hyphens or underscores")
    if not 12<=len(password)<=128 or role not in ("admin","analyst"):
        raise ValueError("password must be 12–128 characters and role valid")
    with connection(path) as db:
        db.execute("INSERT INTO users(username,password_hash,role) VALUES(?,?,?)",(username.casefold(),hash_password(password),role))

def audit(db,actor,action,subject):
    db.execute("INSERT INTO audit(actor,action,subject,at) VALUES(?,?,?,?)",(actor,action,str(subject),time.time()))
