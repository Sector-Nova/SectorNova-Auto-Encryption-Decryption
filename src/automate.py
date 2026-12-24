import base64
import re
import secrets
import time
from typing import Optional

from src.readability import evaluate_readability
from src.encryption import encrypt_aes_256_gcm
from src.identification import identify_cipher
from src.decryption import comprehensive_decrypt, MIN_DICTIONARY_SHARE, _dictionary_share

READABLE_ACCEPT_THRESHOLD = 0.42
_CLASSICAL_METHOD_PREFIXES = ("Vigenere", "Rail Fence", "Caesar", "ROT47", "Atbash", "Single-Byte XOR")


def _is_classical_method(method: str) -> bool:
    base = str(method).split("->")[-1].strip()
    return base.startswith(_CLASSICAL_METHOD_PREFIXES)
HASH_METHODS = {"MD5 Hash", "SHA-1 Hash", "SHA-256 Hash", "SHA-512 Hash"}


def _looks_like_aes_payload(text: str) -> bool:
    t = text.strip()
    if len(t) < 40 or not re.fullmatch(r'[A-Za-z0-9+/=]+', t) or len(t) % 4 != 0:
        return False
    try:
        raw = base64.b64decode(t.encode('ascii'), validate=True)
        # AES-256-GCM payload = 16-byte salt + 12-byte nonce + >=16-byte tag
        return len(raw) >= 44
    except Exception:
        return False


def auto_process(
    text: str,
    key: Optional[str] = None,
    mode: str = "auto",
    max_depth: int = 2,
    guess: Optional[str] = None,
) -> dict:
    """Unified automated pipeline.

    - Readable text  -> automatically encrypt with AES-256-GCM (PBKDF2 + random salt/nonce -> Base64).
    - Unreadable text -> automatically identify algorithm (rules + ML) and decrypt/decode if possible.
    - Never fabricates a decrypted output; fails honestly with a clear reason.
    """
    start = time.time()
    # Preserve the input exactly: spaces are cipher characters for e.g.
    # Rail Fence, so never trim/collapse them before decryption/encryption.
    clean_text = text or ""
    stripped_text = clean_text.strip()
    clean_key = (key or "").strip() or None
    mode_norm = (mode or "auto").strip().lower()

    steps = []
    if not stripped_text:
        return {
            "success": False,
            "action": "FAILED",
            "detected_type": "EMPTY",
            "override_used": False,
            "readability": evaluate_readability(""),
            "algorithm": None,
            "confidence": 0.0,
            "output": None,
            "generated_key": None,
            "key_provided": bool(clean_key),
            "top_predictions": [],
            "candidates": [],
            "steps": ["No input text received."],
            "reason": "Input text is empty.",
            "execution_time_ms": 0.0,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        }

    # Step 1: Readability analysis
    readability = evaluate_readability(clean_text)
    steps.append(
        f"Readability scan: score={readability['score']:.3f}, "
        f"confidence={readability['confidence'] * 100:.1f}%, "
        f"entropy={readability['details']['entropy']:.2f} bits/char "
        f"-> {'READABLE' if readability['is_readable'] else 'UNREADABLE'} ({readability['reason']})"
    )

    override_used = False
    if mode_norm == "encrypt":
        should_encrypt = True
        override_used = not readability["is_readable"]
        steps.append("Manual override active: forcing ENCRYPTION mode.")
    elif mode_norm == "decrypt":
        should_encrypt = False
        override_used = readability["is_readable"]
        steps.append("Manual override active: forcing DECRYPTION mode.")
    else:
        should_encrypt = readability["is_readable"]
        steps.append(
            "Auto-decision: Input is READABLE -> routing to ENCRYPTION engine."
            if should_encrypt
            else "Auto-decision: Input is UNREADABLE -> routing to IDENTIFICATION & DECRYPTION engine."
        )

    # Ambiguous readable text with zero dictionary words (e.g. Rail Fence /
    # Vigenere ciphertext made of short fragments) may still be ciphertext:
    # look for a strong decryption first, and only encrypt if none exists.
    precomputed_candidates = None
    if should_encrypt and mode_norm == "auto" and readability["details"]["dictionary_ratio"] < MIN_DICTIONARY_SHARE:
        precomputed_candidates = comprehensive_decrypt(
            clean_text, key=clean_key, max_depth=max_depth, guess=guess
        )
        if any(c[2] >= READABLE_ACCEPT_THRESHOLD for c in precomputed_candidates):
            should_encrypt = False
            steps.append(
                "Readability score was ambiguous with no dictionary words, but a strong "
                "decryption candidate exists -> routing to DECRYPTION engine."
            )

    # Branch A: Encrypt readable text
    if should_encrypt:
        generated_key = None
        passphrase = clean_key
        if not passphrase:
            generated_key = secrets.token_urlsafe(18)
            passphrase = generated_key
            steps.append("No passphrase provided -> generated a cryptographically secure random passphrase.")
        else:
            steps.append("Using user-supplied passphrase for key derivation.")

        enc = encrypt_aes_256_gcm(clean_text, passphrase)
        steps.append(
            "Derived 256-bit key via PBKDF2-HMAC-SHA256 (200,000 iterations) "
            f"with random 16-byte salt ({enc['salt_hex'][:12]}...) and 12-byte nonce ({enc['nonce_hex'][:12]}...)."
        )
        steps.append("Encrypted plaintext with AES-256-GCM and encoded [salt + nonce + ciphertext] as Base64.")

        return {
            "success": True,
            "action": "ENCRYPT",
            "detected_type": "READABLE_TEXT",
            "override_used": override_used,
            "readability": readability,
            "algorithm": "AES-256-GCM",
            "confidence": readability["confidence"],
            "output": enc["ciphertext"],
            "generated_key": generated_key,
            "salt_hex": enc["salt_hex"],
            "nonce_hex": enc["nonce_hex"],
            "key_provided": bool(clean_key),
            "top_predictions": [],
            "candidates": [],
            "steps": steps,
            "reason": "Readable text automatically encrypted with AES-256-GCM.",
            "execution_time_ms": round((time.time() - start) * 1000, 2),
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        }

    # Branch B: Identify algorithm and decrypt/decode unreadable text
    predictions = [
        {"algorithm": algo, "confidence": round(float(conf), 4)}
        for algo, conf in identify_cipher(clean_text)
    ]
    if predictions:
        pred_summary = ", ".join(
            f"{p['algorithm']} ({p['confidence'] * 100:.1f}%)" for p in predictions
        )
        steps.append(f"Algorithm identification (rules + ML): {pred_summary}.")
    else:
        steps.append("Algorithm identification: no strong rule/ML match found.")

    if clean_key:
        steps.append("Attempting authenticated AES-256-GCM decryption using supplied passphrase.")
    steps.append(
        f"Running multi-layer decoding & classical cryptanalysis "
        f"(Base64/32/85, Hex, Binary, URL, Morse, Caesar/ROT, ROT47, Atbash, Vigenere, Rail Fence, single-byte XOR; max_depth={max_depth})."
    )

    raw_candidates = precomputed_candidates if precomputed_candidates is not None else comprehensive_decrypt(
        clean_text, key=clean_key, max_depth=max_depth, guess=guess
    )

    # Separate informational hash/modern notices from real plaintext candidates.
    # Classical candidates must also reach the dictionary-share threshold;
    # below it they are gibberish and must not be shown as an answer.
    info_entries = [c for c in raw_candidates if c[2] == 0.0]
    real_candidates = [
        c for c in raw_candidates
        if c[2] >= READABLE_ACCEPT_THRESHOLD
        and (not _is_classical_method(c[0]) or _dictionary_share(c[1]) >= MIN_DICTIONARY_SHARE)
    ]

    # Case 1: One-way hash detected (and no real decryption succeeded)
    hash_hits = [c for c in info_entries if c[0] in HASH_METHODS]
    if hash_hits and not real_candidates:
        hash_name = hash_hits[0][0]
        steps.append(f"Matched {hash_name} digest pattern. One-way cryptographic hashes cannot be reversed.")
        guess_matches = None
        guess_hash = None
        if guess is not None:
            from src.decryption import verify_sha256_guess, sha256_hexdigest
            guess_matches = verify_sha256_guess(clean_text, guess)
            guess_hash = sha256_hexdigest(guess)
            steps.append(
                f"Guess verification: SHA-256(guess) {'MATCHES' if guess_matches else 'does NOT match'} the digest."
            )
        return {
            "success": True,
            "action": "IDENTIFY_ONLY",
            "detected_type": "ONE_WAY_HASH",
            "override_used": override_used,
            "readability": readability,
            "algorithm": hash_name,
            "confidence": round(float(hash_hits[0][3]), 4),
            "output": None,
            "generated_key": None,
            "key_provided": bool(clean_key),
            "guess": guess,
            "guess_matches": guess_matches,
            "guess_hash": guess_hash,
            "top_predictions": predictions,
            "candidates": [],
            "steps": steps,
            "reason": f"{hash_name} is a one-way cryptographic hash and cannot be decrypted (only verified against a known input)."
            + (
                f" Guess verification: {'MATCH' if guess_matches else 'NO MATCH'} "
                f"(SHA-256(guess)={guess_hash})."
                if guess is not None
                else ""
            ),
            "execution_time_ms": round((time.time() - start) * 1000, 2),
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        }

    # Case 2: Valid decryption / decoding found!
    if real_candidates:
        best_method, best_text, best_score, best_conf = real_candidates[0]
        steps.append(
            f"Recovered readable output via {best_method} "
            f"(readability score={best_score:.3f}, confidence={best_conf * 100:.1f}%)."
        )
        alt_candidates = [
            {
                "method": m,
                "output": o,
                "score": round(float(s), 3),
                "confidence": round(float(c), 3),
            }
            for m, o, s, c in real_candidates[:8]
        ]
        return {
            "success": True,
            "action": "DECRYPT",
            "detected_type": "UNREADABLE_OR_ENCODED",
            "override_used": override_used,
            "readability": readability,
            "algorithm": best_method,
            "confidence": round(float(best_conf), 4),
            "output": best_text,
            "generated_key": None,
            "key_provided": bool(clean_key),
            "top_predictions": predictions,
            "candidates": alt_candidates,
            "steps": steps,
            "reason": f"Successfully decrypted/decoded using {best_method}.",
            "execution_time_ms": round((time.time() - start) * 1000, 2),
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        }

    # Case 3: Failed honestly — explain why!
    if stripped_text.startswith("-----BEGIN"):
        reason = "PEM/RSA block detected. A matching private key is required to decrypt RSA ciphertext."
        algo_guess = "RSA"
        det_type = "MODERN_CIPHER"
    elif _looks_like_aes_payload(clean_text):
        if clean_key:
            reason = (
                "Decryption failed: wrong key/passphrase or corrupted ciphertext - the supplied key "
                "did not pass AES-256-GCM authentication (tag verification), or the ciphertext uses "
                "another modern cipher (e.g., Blowfish, ChaCha20, 3DES, DES, RC4) or format."
            )
        else:
            reason = (
                "Input resembles a modern encrypted ciphertext (Base64 binary payload). "
                "Missing key: a valid key/passphrase is required to decrypt it."
            )
        algo_guess = predictions[0]["algorithm"] if predictions else "Modern Cipher (Key Required)"
        det_type = "MODERN_CIPHER"
    else:
        reason = (
            "No encoding, classical cipher, or authenticated decryption produced readable text. "
            "It may be encrypted with a modern cipher requiring a key, or it may be random/garbage data."
        )
        algo_guess = predictions[0]["algorithm"] if predictions else "Unknown"
        det_type = "UNKNOWN_OR_ENCRYPTED"

    steps.append(
        f"No candidate passed the acceptance thresholds (score >= {READABLE_ACCEPT_THRESHOLD:.2f} and, "
        f"for classical ciphers, dictionary-word share >= {MIN_DICTIONARY_SHARE:.2f}). "
        "Stopping honestly without fabricating output."
    )

    return {
        "success": False,
        "action": "FAILED",
        "detected_type": det_type,
        "override_used": override_used,
        "readability": readability,
        "algorithm": algo_guess,
        "confidence": predictions[0]["confidence"] if predictions else 0.0,
        "output": None,
        "generated_key": None,
        "key_provided": bool(clean_key),
        "top_predictions": predictions,
        "candidates": [],
        "steps": steps,
        "reason": reason,
        "execution_time_ms": round((time.time() - start) * 1000, 2),
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
