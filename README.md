# PDF Shield - Digital Signature System
### Information Security Lab Mini Project

## Problem Statement: 

In today’s digital world, PDF documents are widely used for sharing important information such as reports, certificates, and legal documents. However, these documents can be easily modified without detection, leading to serious issues like fraud, data tampering, and identity misuse.

There is a need for a secure system that can:
- Ensure that a document has not been altered after creation.
- Verify the identity of the sender.
- Provide a reliable mechanism to detect tampering.

This project aims to solve these problems by implementing a digital signature-based verification system using ECDSA and hashing techniques.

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
```

---

## Run Tests

```bash

python test_my_module.py

#Testing of full integrated system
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
├── ecdsa_module.py 
├── sha_module.py  
├── static/
│   └── index.html  
├── app.py      
├── database.py    
├── test_my_module.py   
├── test_integration.py  
├── requirements.txt
├── uploads/           
├── signatures/      
├── keys/            
└── database/          
    └── signatures.db
```
