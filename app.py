"""
app.py — Person 4's Responsibility (Part B)
============================================
Flask web server — integrates all 4 modules.
Exposes HTTP routes that Person 3's UI calls via fetch().
"""

import os
import base64
import json
from flask import Flask, request, jsonify, send_from_directory

# ── Import everyone's modules ─────────────────
from ecdsa_module import (           # Person 1
    generate_keys,
    sign_pdf,
    verify_pdf,
    serialize_private_key,
    serialize_public_key,
    load_private_key,
    load_public_key,
)
from sha_module import (             # Person 2
    compute_hash,
    verify_integrity,
    get_hash_info,
)
from database import (               # Person 4 own
    init_db,
    log_action,
    get_history,
    get_stats,
    save_key_record,
)

# ── App setup ─────────────────────────────────
app = Flask(__name__, static_folder="static", template_folder="templates")

UPLOAD_DIR    = "uploads"
SIGNATURE_DIR = "signatures"
KEY_DIR       = "keys"

for d in [UPLOAD_DIR, SIGNATURE_DIR, KEY_DIR, "database"]:
    os.makedirs(d, exist_ok=True)

init_db()   # create tables if not exist


# ─────────────────────────────────────────────
# SERVE FRONTEND (Person 3's UI)
# ─────────────────────────────────────────────

@app.route("/")
def index():
    return send_from_directory("static", "index.html")


# ─────────────────────────────────────────────
# ROUTE 1: Generate Keys
# POST /api/keygen
# Person 3 calls this when user clicks "Generate Keys"
# Person 1's generate_keys() does the work
# ─────────────────────────────────────────────

@app.route("/api/keygen", methods=["POST"])
def api_keygen():
    try:
        private_key, public_key = generate_keys()          # Person 1

        priv_pem = serialize_private_key(private_key)
        pub_pem  = serialize_public_key(public_key)

        # Save to disk (Person 4's file handling)
        priv_path = os.path.join(KEY_DIR, "ecdsa_private.pem")
        pub_path  = os.path.join(KEY_DIR, "ecdsa_public.pem")
        with open(priv_path, "wb") as f: f.write(priv_pem)
        with open(pub_path,  "wb") as f: f.write(pub_pem)

        # Save public key to DB (Person 4's database)
        save_key_record("default", pub_pem.decode())

        return jsonify({
            "status": "success",
            "message": "ECDSA P-256 key pair generated",
            "public_key_preview": pub_pem.decode()[:120] + "...",
            "private_key_saved": priv_path,
            "public_key_saved":  pub_path,
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


# ─────────────────────────────────────────────
# ROUTE 2: Sign PDF
# POST /api/sign  (multipart: file=<pdf>)
# Person 3 calls this when user clicks "Sign"
# Person 1 signs, Person 2 hashes, Person 4 saves + logs
# ─────────────────────────────────────────────

@app.route("/api/sign", methods=["POST"])
def api_sign():
    if "file" not in request.files:
        return jsonify({"status": "error", "message": "No file uploaded"}), 400

    pdf_file = request.files["file"]
    filename = pdf_file.filename

    # Person 4: save uploaded file
    pdf_path = os.path.join(UPLOAD_DIR, filename)
    pdf_file.save(pdf_path)

    # Check keys exist
    priv_path = os.path.join(KEY_DIR, "ecdsa_private.pem")
    if not os.path.exists(priv_path):
        return jsonify({
            "status": "error",
            "message": "No keys found. Generate keys first."
        }), 400

    try:
        # Person 2: compute SHA-256 hash
        hash_info = get_hash_info(pdf_path)

        # Person 1: sign the PDF
        with open(priv_path, "rb") as f:
            private_key = load_private_key(f.read())

        signature    = sign_pdf(pdf_path, private_key)
        pub_key_path = os.path.join(KEY_DIR, "ecdsa_public.pem")
        with open(pub_key_path, "rb") as f:
            pub_pem = f.read()

        # Person 4: save signature bundle as JSON
        bundle = {
            "filename":     filename,
            "algorithm":    "ECDSA",
            "hash_sha256":  hash_info["hash"],
            "signature_b64": base64.b64encode(signature).decode(),
            "public_key_pem": pub_pem.decode(),
        }
        bundle_name = filename.replace(".pdf", "") + "_signature.json"
        bundle_path = os.path.join(SIGNATURE_DIR, bundle_name)
        with open(bundle_path, "w") as f:
            json.dump(bundle, f, indent=2)

        # Person 4: log to database
        log_action(filename, "sign", "ECDSA", "success",
                   hash_sha256=hash_info["hash"], sig_file=bundle_name)

        return jsonify({
            "status":         "success",
            "filename":       filename,
            "hash":           hash_info["hash"],
            "hash_short":     hash_info["short"],
            "signature_size": len(signature),
            "signature_file": bundle_name,
        })

    except Exception as e:
        log_action(filename, "sign", "ECDSA", f"error: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500


# ─────────────────────────────────────────────
# ROUTE 3: Verify PDF
# POST /api/verify  (multipart: file=<pdf>, sig=<json>)
# Person 3 calls this when user clicks "Verify"
# Person 2 checks integrity, Person 1 checks authenticity
# ─────────────────────────────────────────────

@app.route("/api/verify", methods=["POST"])
def api_verify():
    if "file" not in request.files or "sig" not in request.files:
        return jsonify({"status": "error",
                        "message": "Upload both the PDF and its signature file"}), 400

    pdf_file = request.files["file"]
    sig_file = request.files["sig"]
    filename = pdf_file.filename

    # Person 4: save uploaded file temporarily
    pdf_path = os.path.join(UPLOAD_DIR, "verify_" + filename)
    pdf_file.save(pdf_path)

    try:
        # Load signature bundle
        bundle = json.load(sig_file)
        original_hash = bundle["hash_sha256"]
        signature     = base64.b64decode(bundle["signature_b64"])
        pub_pem       = bundle["public_key_pem"].encode()
        public_key    = load_public_key(pub_pem)          # Person 1

        # Person 2: check integrity (hash comparison)
        integrity_ok = verify_integrity(pdf_path, original_hash)

        # Person 1: check authenticity (ECDSA signature)
        authenticity_ok = verify_pdf(pdf_path, signature, public_key)

        # Determine overall result
        if integrity_ok and authenticity_ok:
            result  = "valid"
            message = "Document is authentic and untampered."
        elif not integrity_ok:
            result  = "tampered"
            message = "Document has been modified since signing!"
        else:
            result  = "invalid"
            message = "Signature is invalid or wrong key used."

        current_hash = compute_hash(pdf_path)

        # Person 4: log result
        log_action(filename, "verify", "ECDSA", result,
                   hash_sha256=current_hash)

        return jsonify({
            "status":           "success",
            "result":           result,
            "message":          message,
            "integrity":        integrity_ok,
            "authenticity":     authenticity_ok,
            "original_hash":    original_hash[:32] + "...",
            "current_hash":     current_hash[:32] + "...",
            "hashes_match":     integrity_ok,
        })

    except Exception as e:
        log_action(filename, "verify", "ECDSA", f"error: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500

    finally:
        # Clean up temp verify file
        if os.path.exists(pdf_path):
            os.remove(pdf_path)


# ─────────────────────────────────────────────
# ROUTE 4: History Log
# GET /api/history
# Person 3's history page reads this
# ─────────────────────────────────────────────

@app.route("/api/history", methods=["GET"])
def api_history():
    history = get_history(limit=50)
    return jsonify({"status": "success", "history": history})


# ─────────────────────────────────────────────
# ROUTE 5: Dashboard Stats
# GET /api/stats
# Person 3's dashboard reads this
# ─────────────────────────────────────────────

@app.route("/api/stats", methods=["GET"])
def api_stats():
    stats = get_stats()
    return jsonify({"status": "success", "stats": stats})


# ─────────────────────────────────────────────
# RUN
# ─────────────────────────────────────────────

if __name__ == "__main__":
    print("\n  PDF Digital Signature System")
    print("  Open http://localhost:5000 in your browser\n")
    app.run(debug=True, port=5000)
