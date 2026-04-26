"""
ecdsa_module.py — Person 1's Responsibility
============================================
ECDSA key generation, PDF signing, and signature verification.
This file is self-contained. Share it with the team — Person 4 imports it.
"""

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidSignature


# ─────────────────────────────────────────────
# 1. KEY GENERATION
# ─────────────────────────────────────────────

def generate_keys():
    """
    Generate an ECDSA key pair using NIST P-256 curve.
    Returns: (private_key, public_key)
    """
    private_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
    public_key  = private_key.public_key()
    return private_key, public_key


def serialize_private_key(private_key) -> bytes:
    """Convert private key object → PEM bytes (for saving to file)."""
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )


def serialize_public_key(public_key) -> bytes:
    """Convert public key object → PEM bytes (for saving to file)."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )


def load_private_key(pem: bytes):
    """Load private key from PEM bytes."""
    return serialization.load_pem_private_key(pem, password=None, backend=default_backend())


def load_public_key(pem: bytes):
    """Load public key from PEM bytes."""
    return serialization.load_pem_public_key(pem, backend=default_backend())


# ─────────────────────────────────────────────
# 2. DIGITAL SIGNING
# ─────────────────────────────────────────────

def sign_pdf(pdf_path: str, private_key) -> bytes:
    """
    Sign a PDF file using ECDSA + SHA-256.
    Reads raw PDF bytes and returns a signature blob (~70 bytes).
    """
    with open(pdf_path, "rb") as f:
        data = f.read()
    signature = private_key.sign(data, ec.ECDSA(hashes.SHA256()))
    return signature


# ─────────────────────────────────────────────
# 3. SIGNATURE VERIFICATION
# ─────────────────────────────────────────────

def verify_pdf(pdf_path: str, signature: bytes, public_key) -> bool:
    """
    Verify a PDF's ECDSA signature.
    Returns True if authentic and untampered, False otherwise.
    """
    with open(pdf_path, "rb") as f:
        data = f.read()
    try:
        public_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False
