"""
test_my_module.py
-----------------
Standalone test for Person 1 — ECDSA Module.
No UI, no database, no teammates needed.
Just run: python test_my_module.py
"""

import os
from pdf_signer import (
    ecdsa_generate_keys,
    ecdsa_sign_pdf,
    ecdsa_verify_pdf,
    serialize_private_key,
    serialize_public_key,
    load_ecdsa_private_key,
    load_ecdsa_public_key,
)

# ── Colors ────────────────────────────────────
GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

passed = 0
failed = 0

def test(name, condition, detail=""):
    global passed, failed
    if condition:
        print(f"  {GREEN}PASS{RESET}  {name}")
        passed += 1
    else:
        print(f"  {RED}FAIL{RESET}  {name}" + (f"  ← {detail}" if detail else ""))
        failed += 1


# ── Create a fake PDF to test with ────────────
FAKE_PDF = "test_document.pdf"
FAKE_PDF_TAMPERED = "test_document_tampered.pdf"

with open(FAKE_PDF, "wb") as f:
    f.write(b"%PDF-1.4 Hello, this is a sample document for testing ECDSA signing.")

with open(FAKE_PDF_TAMPERED, "wb") as f:
    f.write(b"%PDF-1.4 Hello, this is a MODIFIED document (tampered by attacker).")


# ══════════════════════════════════════════════
print(f"\n{BOLD}TEST 1 — Key Generation{RESET}")
# ══════════════════════════════════════════════
priv, pub = ecdsa_generate_keys()

test("Private key object created",       priv is not None)
test("Public key object created",        pub  is not None)

priv_pem = serialize_private_key(priv)
pub_pem  = serialize_public_key(pub)

test("Private key is PEM format",        b"BEGIN PRIVATE KEY" in priv_pem)
test("Public key is PEM format",         b"BEGIN PUBLIC KEY"  in pub_pem)
test("Private key reasonable length",    200 < len(priv_pem) < 500)
test("Public key reasonable length",     100 < len(pub_pem)  < 300)


# ══════════════════════════════════════════════
print(f"\n{BOLD}TEST 2 — Signing{RESET}")
# ══════════════════════════════════════════════
signature = ecdsa_sign_pdf(FAKE_PDF, priv)

test("Signature is bytes",               isinstance(signature, bytes))
test("Signature has non-zero length",    len(signature) > 0)
test("Signature is ~70 bytes (P-256)",   60 < len(signature) < 80,
     f"got {len(signature)} bytes")

# Two signatures of the same file should be different (ECDSA uses random nonce)
sig2 = ecdsa_sign_pdf(FAKE_PDF, priv)
test("Each signature is unique (nonce)", signature != sig2,
     "ECDSA should produce different sig each time")


# ══════════════════════════════════════════════
print(f"\n{BOLD}TEST 3 — Verification (valid cases){RESET}")
# ══════════════════════════════════════════════
test("Original sig verified with correct key",
     ecdsa_verify_pdf(FAKE_PDF, signature, pub) == True)

test("Second sig also verified with correct key",
     ecdsa_verify_pdf(FAKE_PDF, sig2, pub) == True)


# ══════════════════════════════════════════════
print(f"\n{BOLD}TEST 4 — Tamper Detection{RESET}")
# ══════════════════════════════════════════════
test("Tampered PDF rejected (correct key, wrong content)",
     ecdsa_verify_pdf(FAKE_PDF_TAMPERED, signature, pub) == False)

# Corrupt the signature by flipping one byte
corrupted_sig = bytearray(signature)
corrupted_sig[10] ^= 0xFF          # flip all bits in byte 10
corrupted_sig = bytes(corrupted_sig)
test("Corrupted signature rejected",
     ecdsa_verify_pdf(FAKE_PDF, corrupted_sig, pub) == False)


# ══════════════════════════════════════════════
print(f"\n{BOLD}TEST 5 — Wrong Key Rejection{RESET}")
# ══════════════════════════════════════════════
priv_other, pub_other = ecdsa_generate_keys()
test("Sig rejected when verified with a different public key",
     ecdsa_verify_pdf(FAKE_PDF, signature, pub_other) == False)

test("Sig rejected when verified with wrong key (sig2 also)",
     ecdsa_verify_pdf(FAKE_PDF, sig2, pub_other) == False)


# ══════════════════════════════════════════════
print(f"\n{BOLD}TEST 6 — Save & Load Keys (File Round-trip){RESET}")
# ══════════════════════════════════════════════
os.makedirs("test_keys", exist_ok=True)

with open("test_keys/ecdsa_private.pem", "wb") as f: f.write(priv_pem)
with open("test_keys/ecdsa_public.pem",  "wb") as f: f.write(pub_pem)

with open("test_keys/ecdsa_private.pem", "rb") as f: loaded_priv_pem = f.read()
with open("test_keys/ecdsa_public.pem",  "rb") as f: loaded_pub_pem  = f.read()

test("Private key PEM survives file save/load", loaded_priv_pem == priv_pem)
test("Public key PEM survives file save/load",  loaded_pub_pem  == pub_pem)

loaded_priv = load_ecdsa_private_key(loaded_priv_pem)
loaded_pub  = load_ecdsa_public_key(loaded_pub_pem)

sig_from_loaded = ecdsa_sign_pdf(FAKE_PDF, loaded_priv)
test("Can sign with reloaded private key",
     ecdsa_verify_pdf(FAKE_PDF, sig_from_loaded, loaded_pub) == True)
test("Original sig still valid after key reload",
     ecdsa_verify_pdf(FAKE_PDF, signature, loaded_pub) == True)


# ══════════════════════════════════════════════
print(f"\n{BOLD}TEST 7 — Edge Cases{RESET}")
# ══════════════════════════════════════════════

# Empty file
with open("test_empty.pdf", "wb") as f: f.write(b"")
empty_sig = ecdsa_sign_pdf("test_empty.pdf", priv)
test("Can sign an empty file",
     ecdsa_verify_pdf("test_empty.pdf", empty_sig, pub) == True)

# Large file (~1 MB)
with open("test_large.pdf", "wb") as f: f.write(b"A" * 1_000_000)
large_sig = ecdsa_sign_pdf("test_large.pdf", priv)
test("Can sign a 1 MB file",
     ecdsa_verify_pdf("test_large.pdf", large_sig, pub) == True)


# ── Cleanup temp files ─────────────────────────
for f in ["test_empty.pdf", "test_large.pdf",
          FAKE_PDF, FAKE_PDF_TAMPERED]:
    if os.path.exists(f): os.remove(f)


# ── Summary ────────────────────────────────────
total = passed + failed
print(f"\n{'─'*45}")
print(f"  {BOLD}Results: {passed}/{total} tests passed{RESET}")
if failed == 0:
    print(f"  {GREEN}{BOLD}All tests passed — your module is working correctly!{RESET}")
else:
    print(f"  {RED}{BOLD}{failed} test(s) failed — check the FAIL lines above.{RESET}")
print(f"{'─'*45}\n")
