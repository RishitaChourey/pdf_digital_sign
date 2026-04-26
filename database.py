"""
database.py — Person 4's Responsibility (Part A)
=================================================
SQLite database setup and all log/history operations.
"""

import sqlite3
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "database", "signatures.db")


def get_connection():
    """Open and return a database connection."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row   # rows behave like dicts
    return conn


def init_db():
    """
    Create the database tables if they don't exist.
    Called once when the app starts.
    """
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = get_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS history (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            filename    TEXT    NOT NULL,
            action      TEXT    NOT NULL,   -- 'sign' or 'verify'
            algorithm   TEXT    NOT NULL,   -- 'ECDSA'
            result      TEXT    NOT NULL,   -- 'success', 'valid', 'invalid', 'tampered'
            hash_sha256 TEXT,
            sig_file    TEXT,
            timestamp   TEXT    NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS keys (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            label       TEXT    NOT NULL,
            public_key  TEXT    NOT NULL,
            created_at  TEXT    NOT NULL
        )
    """)
    conn.commit()
    conn.close()


# ─────────────────────────────────────────────
# HISTORY LOG
# ─────────────────────────────────────────────

def log_action(filename: str, action: str, algorithm: str,
               result: str, hash_sha256: str = None, sig_file: str = None):
    """Save a sign/verify event to the history log."""
    conn = get_connection()
    conn.execute("""
        INSERT INTO history (filename, action, algorithm, result, hash_sha256, sig_file, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (filename, action, algorithm, result,
          hash_sha256, sig_file, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    conn.commit()
    conn.close()


def get_history(limit: int = 50) -> list:
    """Return the most recent history entries as a list of dicts."""
    conn = get_connection()
    rows = conn.execute("""
        SELECT * FROM history ORDER BY id DESC LIMIT ?
    """, (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_stats() -> dict:
    """Return summary statistics for the dashboard."""
    conn = get_connection()
    total     = conn.execute("SELECT COUNT(*) FROM history").fetchone()[0]
    signed    = conn.execute("SELECT COUNT(*) FROM history WHERE action='sign'").fetchone()[0]
    verified  = conn.execute("SELECT COUNT(*) FROM history WHERE action='verify'").fetchone()[0]
    tampered  = conn.execute("SELECT COUNT(*) FROM history WHERE result='tampered'").fetchone()[0]
    conn.close()
    return {
        "total": total,
        "signed": signed,
        "verified": verified,
        "tampered": tampered,
    }


# ─────────────────────────────────────────────
# KEY STORE
# ─────────────────────────────────────────────

def save_key_record(label: str, public_key_pem: str):
    """Store a public key in the DB for reference."""
    conn = get_connection()
    conn.execute("""
        INSERT INTO keys (label, public_key, created_at) VALUES (?, ?, ?)
    """, (label, public_key_pem, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    conn.commit()
    conn.close()
