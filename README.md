# PDF Shield — Digital Signature System
## Information Security Lab Mini Project

---

## Team Responsibilities

| File | Responsibility |
|------|---------------|
| `ecdsa_module.py` | Key generation, signing, verification |
| `sha_module.py`   | SHA-256 hashing, tamper detection |
| `static/index.html` | Full web UI (sign, verify, keys, history pages) |
| `app.py` + `database.py` | Flask backend, SQLite DB, integration |

---

## Setup (run once)

```bash
pip install flask cryptography
```

---

## Run the System

```bash
python app.py
# Open http://localhost:5000
```

---

## Run Tests

```bash

python test_my_module.py

# Test the full integrated system
python test_integration.py
```

---

## Workflow

1. Go to **Keys** tab → click Generate ECDSA Key Pair
2. Go to **Sign** tab → upload a PDF → click Sign → download the `_signature.json` file
3. Go to **Verify** tab → upload the same PDF + the JSON → click Verify
4. Go to **History** tab → see all actions logged

---

## Project Structure

```
pdf_shield/
├── ecdsa_module.py       ← Person 1
├── sha_module.py         ← Person 2
├── static/
│   └── index.html        ← Person 3
├── app.py                ← Person 4
├── database.py           ← Person 4
├── test_my_module.py     ← Person 1 (unit tests)
├── test_integration.py   ← Person 4 (integration tests)
├── requirements.txt
├── uploads/              ← auto-created
├── signatures/           ← auto-created
├── keys/                 ← auto-created
└── database/             ← auto-created
    └── signatures.db
```
