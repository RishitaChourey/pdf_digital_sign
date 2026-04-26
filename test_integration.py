"""
test_integration.py — Person 4's Responsibility
=================================================
Full end-to-end integration tests.
Tests the entire pipeline: keygen → sign → verify → tamper → history.
Run: python test_integration.py
"""

import os, sys, json, base64, shutil

# ── Import all modules ───────────────────────
from ecdsa_module import (
    generate_keys, sign_pdf, verify_pdf,
    serialize_private_key, serialize_public_key,
    load_private_key, load_public_key,
)
from sha_module import compute_hash, verify_integrity, get_hash_info
from database  import init_db, log_action, get_history, get_stats

GREEN = "\033[92m"; RED = "\033[91m"; CYAN = "\033[96m"
BOLD  = "\033[1m";  RESET = "\033[0m"

passed = 0; failed = 0

def test(name, condition, detail=""):
    global passed, failed
    if condition:
        print(f"  {GREEN}PASS{RESET}  {name}")
        passed += 1
    else:
        print(f"  {RED}FAIL{RESET}  {name}" + (f" ← {detail}" if detail else ""))
        failed += 1

# ── Setup ─────────────────────────────────────
TEST_DIR = "test_integration_tmp"
os.makedirs(TEST_DIR, exist_ok=True)

# Create a sample PDF
PDF_PATH     = os.path.join(TEST_DIR, "sample.pdf")
PDF_TAMPERED = os.path.join(TEST_DIR, "sample_tampered.pdf")
SIG_PATH     = os.path.join(TEST_DIR, "sample_sig.json")
KEY_DIR      = os.path.join(TEST_DIR, "keys")
os.makedirs(KEY_DIR, exist_ok=True)

with open(PDF_PATH, "wb") as f:
    f.write(b"%PDF-1.4 This is a test document. Information Security Lab Project.")
with open(PDF_TAMPERED, "wb") as f:
    f.write(b"%PDF-1.4 This is a MODIFIED document. Tampered by attacker!")


# ══════════════════════════════════════════════
print(f"\n{BOLD}TEST SUITE 1 — Person 1: Key Generation{RESET}")
# ══════════════════════════════════════════════
priv, pub = generate_keys()
priv_pem  = serialize_private_key(priv)
pub_pem   = serialize_public_key(pub)

priv_path = os.path.join(KEY_DIR, "ecdsa_private.pem")
pub_path  = os.path.join(KEY_DIR, "ecdsa_public.pem")
with open(priv_path, "wb") as f: f.write(priv_pem)
with open(pub_path,  "wb") as f: f.write(pub_pem)

test("Keys generated",            priv is not None and pub is not None)
test("Private key PEM format",    b"BEGIN PRIVATE KEY" in priv_pem)
test("Public key PEM format",     b"BEGIN PUBLIC KEY"  in pub_pem)
test("Keys saved to disk",        os.path.exists(priv_path) and os.path.exists(pub_path))

# Reload from disk
loaded_priv = load_private_key(open(priv_path,"rb").read())
loaded_pub  = load_public_key(open(pub_path,"rb").read())
test("Keys reload from disk correctly", loaded_priv is not None and loaded_pub is not None)


# ══════════════════════════════════════════════
print(f"\n{BOLD}TEST SUITE 2 — Person 2: SHA Hashing{RESET}")
# ══════════════════════════════════════════════
hash_info = get_hash_info(PDF_PATH)
original_hash = hash_info["hash"]

test("SHA-256 hash generated",          len(original_hash) == 64)
test("Hash is hex string",              all(c in '0123456789abcdef' for c in original_hash))
test("Hash is reproducible",            compute_hash(PDF_PATH) == original_hash)
test("Different file = different hash", compute_hash(PDF_TAMPERED) != original_hash)
test("Integrity check passes (original)", verify_integrity(PDF_PATH, original_hash))
test("Integrity check fails (tampered)", not verify_integrity(PDF_TAMPERED, original_hash))


# ══════════════════════════════════════════════
print(f"\n{BOLD}TEST SUITE 3 — Person 1: Signing{RESET}")
# ══════════════════════════════════════════════
signature = sign_pdf(PDF_PATH, loaded_priv)

test("Signature produced",           isinstance(signature, bytes) and len(signature) > 0)
test("Signature size ~70 bytes",     60 < len(signature) < 80)
test("Two sigs are unique (nonce)",  sign_pdf(PDF_PATH, loaded_priv) != signature)


# ══════════════════════════════════════════════
print(f"\n{BOLD}TEST SUITE 4 — Person 4: Save Signature Bundle{RESET}")
# ══════════════════════════════════════════════
bundle = {
    "filename":      "sample.pdf",
    "algorithm":     "ECDSA",
    "hash_sha256":   original_hash,
    "signature_b64": base64.b64encode(signature).decode(),
    "public_key_pem": pub_pem.decode(),
}
with open(SIG_PATH, "w") as f:
    json.dump(bundle, f, indent=2)

test("Bundle JSON saved to disk",      os.path.exists(SIG_PATH))
test("Bundle contains all fields",     all(k in bundle for k in
     ["filename","algorithm","hash_sha256","signature_b64","public_key_pem"]))

# Reload bundle
with open(SIG_PATH) as f:
    loaded_bundle = json.load(f)
recovered_sig  = base64.b64decode(loaded_bundle["signature_b64"])
recovered_pub  = load_public_key(loaded_bundle["public_key_pem"].encode())
test("Signature recoverable from bundle", recovered_sig == signature)


# ══════════════════════════════════════════════
print(f"\n{BOLD}TEST SUITE 5 — Person 1: Verification{RESET}")
# ══════════════════════════════════════════════
test("Valid PDF + valid sig → True",
     verify_pdf(PDF_PATH, recovered_sig, recovered_pub))

test("Tampered PDF + valid sig → False",
     not verify_pdf(PDF_TAMPERED, recovered_sig, recovered_pub))

_, other_pub = generate_keys()
test("Valid PDF + wrong key → False",
     not verify_pdf(PDF_PATH, recovered_sig, other_pub))

corrupted = bytearray(recovered_sig); corrupted[5] ^= 0xFF
test("Corrupted sig → False",
     not verify_pdf(PDF_PATH, bytes(corrupted), recovered_pub))


# ══════════════════════════════════════════════
print(f"\n{BOLD}TEST SUITE 6 — Person 4: Database{RESET}")
# ══════════════════════════════════════════════
init_db()
log_action("sample.pdf", "sign",   "ECDSA", "success", original_hash, "sample_sig.json")
log_action("sample.pdf", "verify", "ECDSA", "valid",   original_hash)
log_action("sample.pdf", "verify", "ECDSA", "tampered", compute_hash(PDF_TAMPERED))

history = get_history()
stats   = get_stats()

test("History log has entries",    len(history) >= 3)
test("Stats total >= 3",           stats["total"] >= 3)
test("Stats signed >= 1",          stats["signed"] >= 1)
test("Stats verified >= 1",        stats["verified"] >= 1)
test("Stats tampered >= 1",        stats["tampered"] >= 1)
test("History entries have keys",  all(k in history[0] for k in
     ["id","filename","action","algorithm","result","timestamp"]))


# ══════════════════════════════════════════════
print(f"\n{BOLD}TEST SUITE 7 — Full Pipeline (End-to-End){RESET}")
# ══════════════════════════════════════════════
# Simulate exactly what app.py does when user clicks Sign then Verify

# SIGN flow
e2e_priv, e2e_pub = generate_keys()
e2e_sig   = sign_pdf(PDF_PATH, e2e_priv)
e2e_hash  = compute_hash(PDF_PATH)
e2e_bundle = {
    "hash_sha256":   e2e_hash,
    "signature_b64": base64.b64encode(e2e_sig).decode(),
    "public_key_pem": serialize_public_key(e2e_pub).decode(),
}
log_action("e2e_test.pdf", "sign", "ECDSA", "success", e2e_hash)

# VERIFY flow (legitimate)
e2e_loaded_pub = load_public_key(e2e_bundle["public_key_pem"].encode())
e2e_loaded_sig = base64.b64decode(e2e_bundle["signature_b64"])
integrity_ok   = verify_integrity(PDF_PATH, e2e_bundle["hash_sha256"])
auth_ok        = verify_pdf(PDF_PATH, e2e_loaded_sig, e2e_loaded_pub)
log_action("e2e_test.pdf", "verify", "ECDSA", "valid" if (integrity_ok and auth_ok) else "invalid", e2e_hash)

test("E2E: Sign → Verify (valid doc) = True",  integrity_ok and auth_ok)

# VERIFY flow (tampered document)
integrity_fail = verify_integrity(PDF_TAMPERED, e2e_bundle["hash_sha256"])
auth_fail      = verify_pdf(PDF_TAMPERED, e2e_loaded_sig, e2e_loaded_pub)
log_action("e2e_test.pdf", "verify", "ECDSA", "tampered", compute_hash(PDF_TAMPERED))

test("E2E: Sign → Verify (tampered doc) = False", not integrity_fail and not auth_fail)


# ── Cleanup ───────────────────────────────────
shutil.rmtree(TEST_DIR, ignore_errors=True)

# ── Summary ───────────────────────────────────
total = passed + failed
print(f"\n{'─'*50}")
print(f"  {BOLD}Results: {passed}/{total} tests passed{RESET}")
if failed == 0:
    print(f"  {GREEN}{BOLD}All integration tests passed!{RESET}")
    print(f"  {CYAN}The full system is working correctly.{RESET}")
else:
    print(f"  {RED}{BOLD}{failed} test(s) failed.{RESET}")
print(f"{'─'*50}\n")
