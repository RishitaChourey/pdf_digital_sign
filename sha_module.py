"""
sha_module.py — Person 2's Responsibility
==========================================
SHA-256 hashing for PDF integrity verification and tamper detection.
This file is self-contained. Share it with the team — Person 4 imports it.
"""

import hashlib


# ─────────────────────────────────────────────
# 1. GENERATE FILE HASH
# ─────────────────────────────────────────────

def compute_hash(pdf_path: str) -> str:
    """
    Read a PDF's raw bytes and return its SHA-256 hash (hex string).
    If even one byte changes in the PDF, the hash will be completely different.
    """
    with open(pdf_path, "rb") as f:
        content = f.read()
    return hashlib.sha256(content).hexdigest()


# ─────────────────────────────────────────────
# 2. COMPARE HASHES
# ─────────────────────────────────────────────

def compare_hashes(hash1: str, hash2: str) -> bool:
    """
    Compare two SHA-256 hash strings.
    Returns True if they match (same content), False if different.
    Uses constant-time comparison to prevent timing attacks.
    """
    import hmac
    return hmac.compare_digest(hash1.lower(), hash2.lower())


# ─────────────────────────────────────────────
# 3. TAMPER DETECTION
# ─────────────────────────────────────────────

def verify_integrity(pdf_path: str, original_hash: str) -> bool:
    """
    Check if a PDF matches its original hash.
    Returns True if the file is untampered, False if modified.
    """
    current_hash = compute_hash(pdf_path)
    return compare_hashes(current_hash, original_hash)


def get_hash_info(pdf_path: str) -> dict:
    """
    Return a dict with hash details — useful for displaying in the UI.
    """
    h = compute_hash(pdf_path)
    return {
        "algorithm": "SHA-256",
        "hash": h,
        "short": h[:16] + "...",   # first 16 chars for display
        "length_bits": 256,
    }
