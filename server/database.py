"""SQLite database helpers."""
import sqlite3
from datetime import datetime, timezone
from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS verification_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    code_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    consumed INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users (id)
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT,
    event TEXT NOT NULL,
    detail TEXT,
    ip TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
"""

def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

def close_db(exception=None) -> None:
    db = g.pop("db", None)
    if db is not None: db.close()

def init_db() -> None:
    db = get_db(); db.executescript(SCHEMA); db.commit()

def create_user(username: str, password_hash: str, email: str, phone: str | None) -> int:
    db = get_db()
    cur = db.execute("INSERT INTO users (username, password_hash, email, phone) VALUES (?, ?, ?, ?)",
                     (username, password_hash, email, phone))
    db.commit(); return cur.lastrowid

def get_user_by_username(username: str) -> sqlite3.Row | None:
    db = get_db()
    return db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

def set_failed_attempts(user_id: int, attempts: int, locked_until: str | None) -> None:
    db = get_db()
    db.execute("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
               (attempts, locked_until, user_id))
    db.commit()

def store_code(user_id: int, code_hash: str, expires_at: str) -> None:
    db = get_db()
    db.execute("UPDATE verification_codes SET consumed = 1 WHERE user_id = ? AND consumed = 0", (user_id,))
    db.execute("INSERT INTO verification_codes (user_id, code_hash, expires_at) VALUES (?, ?, ?)",
               (user_id, code_hash, expires_at))
    db.commit()

def get_active_code(user_id: int) -> sqlite3.Row | None:
    db = get_db()
    return db.execute("SELECT * FROM verification_codes WHERE user_id = ? AND consumed = 0 ORDER BY id DESC LIMIT 1",
                      (user_id,)).fetchone()

def bump_code_attempts(code_id: int) -> None:
    db = get_db()
    db.execute("UPDATE verification_codes SET attempts = attempts + 1 WHERE id = ?", (code_id,))
    db.commit()

def consume_code(code_id: int) -> None:
    db = get_db()
    db.execute("UPDATE verification_codes SET consumed = 1 WHERE id = ?", (code_id,))
    db.commit()

def audit(event: str, username: str | None = None, detail: str | None = None,
          ip: str | None = None) -> None:
    db = get_db()
    db.execute("INSERT INTO audit_log (username, event, detail, ip) VALUES (?, ?, ?, ?)",
               (username, event, detail, ip))
    db.commit()
