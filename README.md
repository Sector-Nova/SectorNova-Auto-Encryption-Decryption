# Intelligent Encryption and Decryption System with Cryptographic Algorithm Identification

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?logo=fastapi&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-UI-FF4B4B?logo=streamlit&logoColor=white)
![Cryptography](https://img.shields.io/badge/Cryptography-AES--256--GCM-orange)
![Tests](https://img.shields.io/badge/Tests-16%20passing-brightgreen)

An intelligent, automated system that takes any text input, analyzes it, and decides on its own what to do next: **readable plaintext is encrypted**, while **ciphertext, encoded data, and hashes are identified and decrypted or verified** as far as cryptographically possible — with a clear, honest explanation whenever decryption is not possible.

---

## Table of Contents

- [Overview](#overview)
- [Key Features](#key-features)
- [How It Works](#how-it-works)
- [Supported Algorithms](#supported-algorithms)
- [Project Structure](#project-structure)
- [Architecture](#architecture)
- [Tech Stack](#tech-stack)
- [Getting Started](#getting-started)
- [Usage](#usage)
- [API Reference](#api-reference)
- [Testing](#testing)
- [Dataset and ML Model](#dataset-and-ml-model)
- [Security and Design Principles](#security-and-design-principles)
- [Limitations](#limitations)
- [Future Scope](#future-scope)

---

## Overview

This mini project brings together classical cryptanalysis, modern authenticated encryption, encoding detection, readability analysis, and machine-learning-based algorithm identification into a single pipeline.

Instead of asking the user to pick an algorithm and a mode, the system:

1. **Analyzes the input** (readability, entropy, language patterns, structural patterns).
2. **Routes it automatically** — plain readable text goes to encryption; unreadable input goes to identification and decryption.
3. **Identifies the likely algorithm** using rule-based pattern matching combined with a trained ML classifier.
4. **Attempts decryption/decoding** with every applicable method, ranks the candidates, and returns the best result — labelled with the algorithm that produced it.
5. **Fails honestly** when no candidate is trustworthy, instead of presenting gibberish as an answer.

The project provides three interfaces: a Python library (`src/`), a Streamlit web app, and a FastAPI dashboard, all driven by the same core engine.

---

## Key Features

- **Fully automated pipeline** (`auto_process`): one entry point handles encryption, decryption, decoding, identification, and verification.
- **AES-256-GCM encryption** with PBKDF2-HMAC-SHA256 key derivation (200,000 iterations), random 16-byte salt and 12-byte nonce, serialized as `Base64(salt ‖ nonce ‖ ciphertext ‖ tag)`.
- **Cryptographic algorithm identification** combining rule-based detection with an ML classifier (Logistic Regression, Random Forest, XGBoost) trained on a 20,000-record dataset.
- **Encodings**: Base64, Base32, Base85, Hex, Binary, URL encoding, and Morse code.
- **Classical ciphers**: Caesar/ROT, ROT47, Atbash, Single-byte XOR, **Vigenère** (direct key, dictionary-key attack, and frequency analysis), and **Rail Fence** (2–10 rails, spaces treated as cipher characters).
- **Layered decryption**: nested combinations such as Base64-of-Caesar are unwrapped up to a configurable depth.
- **Dictionary-share ranking**: classical candidates are ranked and gated by the share of real dictionary words (bundled ~10,000-word English list); below the 50% threshold the system reports failure rather than gibberish.
- **One-way hash handling**: MD5 / SHA-1 / SHA-256 / SHA-512 are identified as hashes (not decrypted), with an optional `guess` field to verify a candidate plaintext against a SHA-256 digest.
- **Candidate transparency**: every returned candidate is labelled with the algorithm that produced it, its score, and its confidence.
- **Honest failure modes**: clear errors for a missing key, a wrong key/passphrase (GCM tag verification failure), malformed payloads, and unrecognizable input. The system never fabricates a decrypted output.
- **Two user interfaces**: a Streamlit app for quick analysis and a FastAPI-powered dashboard with dataset analytics and a live pipeline view.

---

## How It Works

```mermaid
flowchart TD
    A[User input text] --> B[Readability analysis<br/>entropy, letter frequency, n-grams, dictionary share]
    B -->|Readable| C[Encrypt with AES-256-GCM<br/>PBKDF2-HMAC-SHA256, random salt + nonce]
    B -->|Unreadable / ambiguous| D[Algorithm identification<br/>rules + ML classifier]
    D --> E[Decryption attempts<br/>encodings, classical ciphers, AES-GCM with key]
    E --> F{Best candidate passes<br/>score + dictionary-share thresholds?}
    F -->|Yes| G[Return plaintext,<br/>labelled by algorithm]
    F -->|No| H{Is it a known hash?}
    H -->|Yes| I[Identify only + optional guess verification]
    H -->|No| J[Honest failure with explanation]
```

**Readability analysis** (`src/readability.py`) scores input using Shannon entropy, printable-character ratio, English letter-frequency deviation, common-bigram score, and dictionary-word ratio. **Ambiguous inputs** (readable-looking but with few dictionary words — a hallmark of transposition/shifted ciphertext) are given a decryption attempt first; only if no strong candidate exists is the text treated as plaintext and encrypted.

---

## Supported Algorithms

| Category | Algorithms | Notes |
|---|---|---|
| **Encodings** | Base64, Base32, Base85, Hex, Binary, URL, Morse | Decoded automatically, including layered combinations |
| **Classical ciphers** | Caesar/ROT, ROT47, Atbash, Single-byte XOR, Vigenère, Rail Fence | Keyless cryptanalysis or direct decryption with a supplied key |
| **Modern encryption** | AES-256-GCM | Authenticated encryption; requires the correct passphrase |
| **Hashes (one-way)** | MD5, SHA-1, SHA-256, SHA-512 | Identified, never "decrypted"; SHA-256 supports `guess` verification |

---

## Project Structure

```text
Intelligent Encryption and Decryption System/
├── data/
│   ├── cryptography_dataset_enhanced.csv   # 20,000-record dataset (Plaintext, Ciphertext, Algorithm, Key)
│   └── english_words.txt                   # ~10,000-word English dictionary for word-share scoring
├── models/
│   └── crypto_classifier.pkl               # Trained ML classifier artifacts
├── src/
│   ├── automate.py                         # Unified auto pipeline: encrypt / decrypt / identify / verify
│   ├── readability.py                      # Readability detector and dictionary-word scoring
│   ├── encryption.py                       # AES-256-GCM encryption & decryption (PBKDF2-HMAC-SHA256)
│   ├── identification.py                   # Rule-based + ML algorithm identification, model training
│   └── decryption.py                       # Decryption engine: encodings, classical, modern, hashes, layered
├── templates/
│   └── index.html                          # FastAPI dashboard UI
├── tests/
│   └── test_crypto_system.py               # Test suite (16 tests)
├── main.py                                 # FastAPI backend and REST API
├── app_streamlit.py                        # Streamlit web application
├── train_classifier.py                     # Trains and evaluates the identification models
├── requirements.txt                        # Python dependencies
└── README.md
```

---

## Architecture

| Module | Responsibility |
|---|---|
| `src/automate.py` | The unified pipeline (`auto_process`): routing by readability, threshold-gated acceptance, honest-failure reporting, optional SHA-256 `guess` verification. |
| `src/readability.py` | Scores text with entropy, letter frequencies, bigrams and dictionary ratio; provides `evaluate_readability` and `dictionary_word_share`. |
| `src/encryption.py` | AES-256-GCM encrypt/decrypt. Key derivation: PBKDF2-HMAC-SHA256, 200,000 iterations, 32-byte key. Payload format: `Base64(salt(16) ‖ nonce(12) ‖ ciphertext ‖ tag(16))`. |
| `src/decryption.py` | All decryption attempts: encodings, classical ciphers (including Vigenère dictionary/frequency attacks and Rail Fence), authenticated AES-GCM decryption, layered unwrapping, and hash identification with guess verification. |
| `src/identification.py` | Rule-based identification (PEM headers, hash lengths, Base64 shape, …) plus the ML classifier; also contains model training/evaluation. |
| `main.py` | FastAPI app exposing the REST API and serving the dashboard. |
| `app_streamlit.py` | Interactive Streamlit front end over `auto_process`. |

---

## Tech Stack

| Layer | Technologies |
|---|---|
| Language | Python 3.10+ |
| Cryptography | `cryptography` (AES-GCM, PBKDF2-HMAC-SHA256) |
| ML / Data | scikit-learn, XGBoost, pandas, NumPy, SciPy |
| Backend | FastAPI, Uvicorn |
| Frontend | Streamlit; HTML/Alpine.js dashboard (`templates/index.html`) |
| Testing | pytest |

---

## Getting Started

### Prerequisites

- Python 3.10 or newer
- pip

### Installation

```bash
git clone <your-repository-url>
cd "Automated Encryption & Decryption"
python -m venv venv

# Windows (PowerShell)
.\venv\Scripts\Activate.ps1

# Linux / macOS
source venv/bin/activate

pip install -r requirements.txt
```

### (Optional) Retrain the identification model

A trained model is already included at `models/crypto_classifier.pkl`. To retrain it from the bundled dataset:

```bash
python train_classifier.py
```

### Run the Streamlit app

```bash
streamlit run app_streamlit.py
```

### Run the FastAPI dashboard

```bash
python main.py
```

Then open <http://127.0.0.1:8000> in your browser.

### Run the tests

```bash
python -m pytest tests -q
```

---

## Usage

### Automated pipeline (recommended)

```python
from src.automate import auto_process

# Readable text -> automatically encrypted (random key generated if none given)
res = auto_process("The quick brown fox outruns the lazy dog at dawn.")
print(res["action"])        # "ENCRYPT"
print(res["output"])        # Base64 AES-256-GCM payload
print(res["generated_key"]) # passphrase needed to decrypt it later

# Ciphertext + passphrase -> automatically decrypted
dec = auto_process(res["output"], key=res["generated_key"])
print(dec["action"])        # "DECRYPT"
print(dec["output"])        # original plaintext
```

### Direct crypto functions

```python
from src.encryption import encrypt_aes_256_gcm, decrypt_aes_256_gcm
from src.decryption import decrypt_vigenere, decrypt_rail_fence

enc = encrypt_aes_256_gcm("Stay curious always", "test123")
decrypt_aes_256_gcm(enc["ciphertext"], "test123")   # -> "Stay curious always"

decrypt_vigenere("Uui svbpetw qrktzqk fzaiww bt Mfqhne mfurvtg", "garden")
# -> "Our project meeting starts on Monday morning"

decrypt_rail_fence("Bsersrdok r u etfinsoaob e", 3)
# -> "Books are our best friends"
```

Inputs are processed **exactly as given** — spaces (including repeated, leading, or trailing spaces) are significant cipher characters and are never trimmed or collapsed during decryption.

### Hash verification with `guess`

```python
import hashlib
from src.automate import auto_process

digest = hashlib.sha256(b"hello world").hexdigest()
res = auto_process(digest, guess="hello world")
print(res["action"])         # "IDENTIFY_ONLY"
print(res["algorithm"])      # "SHA-256 Hash"
print(res["guess_matches"])  # True
```

---

## API Reference

Base URL: `http://127.0.0.1:8000`

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/automate` | Automated encrypt/decrypt/identify pipeline. Accepts `text`, optional `key`, `mode` (`auto`/`encrypt`/`decrypt`), `max_depth`, and optional `guess` for hash verification. |
| `POST` | `/api/encrypt` | Encrypt text with a chosen algorithm. |
| `POST` | `/api/decrypt` | Decrypt a ciphertext with a chosen algorithm/key. |
| `GET` | `/api/stats` | Dataset statistics and system status. |
| `GET` | `/api/dataset` | Paginated, searchable view of the bundled dataset. |
| `GET` | `/api/pipeline/logs` | Sample pipeline activity log. |
| `GET` | `/` | Serves the dashboard UI. |

Example — automated decryption with hash verification:

```bash
curl -X POST http://127.0.0.1:8000/api/automate \
  -H "Content-Type: application/json" \
  -d '{"text": "<sha256-digest>", "guess": "hello world"}'
```

---

## Testing

The suite in `tests/test_crypto_system.py` (16 tests) covers:

- Readability detector (readable vs. garbage vs. encoded input)
- AES-256-GCM round-trip, wrong-key rejection, missing-key and bad-format errors, and a fixed interoperability test vector
- Encodings (Base64, Hex, Morse) and layered decryption (Base64-of-Caesar)
- Algorithm identification (SHA-256, RSA/PEM)
- End-to-end automation: encrypt → decrypt round-trips, generated-key flow, honest failure on garbage
- Vigenère with a supplied key and keyless dictionary/frequency attack
- Rail Fence space preservation, dictionary-share ranking, per-candidate algorithm labels, and below-threshold rejection
- SHA-256 guess verification (match and mismatch)
- The FastAPI `/api/automate` endpoint

```bash
python -m pytest tests -q   # 16 passed
```

---

## Dataset and ML Model

`data/cryptography_dataset_enhanced.csv` contains **20,000 records** with columns `Plaintext`, `Ciphertext`, `Algorithm`, and `Key`, spanning modern ciphers (AES, DES, 3DES, Blowfish, ChaCha20, RC4, RSA) and hashes (MD5, SHA family). It is used to train the identification classifier in `src/identification.py`:

- **Features**: character n-gram TF-IDF (2–4 grams) combined with statistical features (length, entropy, alpha/digit/special ratios, padding and hex indicators).
- **Models compared**: Logistic Regression, Random Forest, and XGBoost; the best performer is saved to `models/crypto_classifier.pkl` together with its vectorizer and label encoder.
- At inference time, ML predictions are blended with rule-based detection and the top results are returned with confidences.

---

## Security and Design Principles

- **Authenticated encryption only for modern data**: AES-256-GCM with a fresh random salt and nonce per message; decryption fails loudly on a wrong key or tampered ciphertext.
- **No fabricated plaintext**: candidates must pass both a score threshold and (for classical ciphers) a minimum dictionary-word share of 50%. Otherwise the system reports failure with an explanation.
- **Hashes are one-way**: they are identified and can be *verified* against a guess, never reversed.
- **Keys are required where cryptography demands them**: keyless attacks are attempted only where they are legitimate (classical ciphers, encodings).
- This is an educational mini project — for production use, follow standard key-management practices and do not expose the API publicly without authentication and rate limiting.

---

## Limitations

- Modern ciphers (AES, RSA, Blowfish, …) cannot be decrypted without the correct key/passphrase; the system identifies them and states that a key is required.
- Cryptographic hashes cannot be reversed; only guess verification is supported.
- Very short or ambiguous inputs may be misrouted by the readability heuristic; the mode override (`encrypt`/`decrypt`) is available in both UIs.
- Keyless classical-cipher attacks work best on reasonably long English texts; very short ciphertexts may not reach the acceptance thresholds and will be reported as failures.

---

## Future Scope

- Additional modern constructions (e.g., RSA-OAEP decryption with PEM keys, ChaCha20-Poly1305) with proper key handling.
- A larger, cleaner identification dataset and probability calibration for sharper algorithm predictions.
- File encryption/decryption (binary-safe) in addition to text.
- Authentication, rate limiting, and deployment hardening for the API; a LICENSE file and CI pipeline (lint + tests) for the repository.

---

*Built as a mini project demonstrating automated cryptographic processing: readability-driven routing, ML-based algorithm identification, classical cryptanalysis, and authenticated modern encryption in one pipeline.*
