import base64
import hashlib
import hmac
import urllib.parse
import re
import string
from collections import Counter
from src.readability import evaluate_readability, COMMON_WORDS, DICTIONARY_WORDS, ENGLISH_FREQ
from src.encryption import decrypt_aes_256_gcm

# Morse mapping
MORSE_CODE_DICT = {
    '.-': 'a', '-...': 'b', '-.-.': 'c', '-..': 'd', '.': 'e',
    '..-.': 'f', '--.': 'g', '....': 'h', '..': 'i', '.---': 'j',
    '-.-': 'k', '.-..': 'l', '--': 'm', '-.': 'n', '---': 'o',
    '.--.': 'p', '--.-': 'q', '.-.': 'r', '...': 's', '-': 't',
    '..-': 'u', '...-': 'v', '.--': 'w', '-..-': 'x', '-.--': 'y',
    '--..': 'z', '.----': '1', '..---': '2', '...--': '3', '....-': '4',
    '.....': '5', '-....': '6', '--...': '7', '---..': '8', '----.': '9',
    '-----': '0', '.-.-.-': '.', '--..--': ',', '..--..': '?'
}

PRINTABLE_SET = set(string.printable)

# ---------------------------------------------------------------------------
# Dictionary helpers (shared by Vigenère / Rail Fence ranking)
# ---------------------------------------------------------------------------

def _dictionary_words(text: str) -> list:
    words = []
    for tok in text.lower().split():
        cleaned = tok.strip(".,!?;:\"'()[]{}<>-")
        if cleaned.isalpha() and len(cleaned) >= 2:
            words.append(cleaned)
    return words


def _valid_dictionary_word_count(text: str) -> tuple:
    """Return (number of valid dictionary words, total words) for ranking."""
    words = _dictionary_words(text)
    return sum(1 for w in words if w in DICTIONARY_WORDS), len(words)


# Minimum share of real dictionary words a classical-cipher candidate must
# reach to be reported. Below it, the candidate is treated as gibberish and
# the caller reports honest failure instead of returning it as an answer.
MIN_DICTIONARY_SHARE = 0.5


def _dictionary_share(text: str) -> float:
    valid, total = _valid_dictionary_word_count(text)
    return valid / total if total else 0.0


# ---------------------------------------------------------------------------
# Vigenère cipher
# ---------------------------------------------------------------------------

# Generic English words tried as keys in the dictionary-key attack. These are
# ordinary dictionary words (nature, colours, everyday nouns/verbs), collected
# independently of any particular ciphertext.
VIGENERE_DICTIONARY_KEYS = [
    "garden", "river", "forest", "flower", "sunset", "sunrise", "mountain",
    "ocean", "winter", "summer", "autumn", "spring", "morning", "evening",
    "window", "bridge", "castle", "village", "harbor", "island", "desert",
    "valley", "meadow", "planet", "rocket", "silver", "golden", "copper",
    "velvet", "crystal", "diamond", "emerald", "sapphire", "amber", "ivory",
    "marble", "bronze", "iron", "steel", "wooden", "paper", "glass", "stone",
    "happy", "brave", "gentle", "quiet", "bright", "rapid", "silent", "swift",
    "clever", "honest", "loyal", "noble", "proud", "wise", "kind", "bold",
    "secret", "hidden", "private", "public", "master", "keeper", "cipher",
    "enigma", "puzzle", "riddle", "mystery", "legend", "myth", "story",
    "letter", "message", "signal", "beacon", "anchor", "compass", "voyage",
    "journey", "wander", "roam", "explore", "discover", "treasure", "gold",
    "silver", "freedom", "liberty", "harmony", "melody", "rhythm", "tempo",
    "alpha", "bravo", "delta", "gamma", "omega", "sigma", "theta", "lambda",
    "key", "lock", "door", "gate", "path", "road", "trail", "route", "way",
    "time", "clock", "watch", "hour", "minute", "second", "moment", "season",
    "apple", "banana", "orange", "lemon", "grape", "peach", "pear", "plum",
    "tiger", "lion", "eagle", "falcon", "wolf", "bear", "horse", "fox",
    "raven", "sparrow", "finch", "heron", "crane", "stork", "owl",
]

VIGENERE_MAX_FREQ_KEY_LEN = 12


def _vigenere_key_shifts(key: str) -> list:
    if not key or not re.search(r'[A-Za-z]', str(key)):
        raise ValueError("Vigenère key is missing or contains no letters.")
    return [ord(c.lower()) - 97 for c in str(key) if c.isalpha()]


def _vigenere_shift_text(text: str, shifts: list, direction: int) -> str:
    out = []
    ki = 0
    for c in text:
        if c.isalpha():
            base = ord('A') if c.isupper() else ord('a')
            out.append(chr(base + (ord(c) - base + direction * shifts[ki % len(shifts)]) % 26))
            ki += 1
        else:
            out.append(c)
    return "".join(out)


def encrypt_vigenere(text: str, key: str) -> str:
    return _vigenere_shift_text(text, _vigenere_key_shifts(key), +1)


def decrypt_vigenere(text: str, key: str) -> str:
    """Decrypt with an explicitly supplied key (used directly, no guessing)."""
    return _vigenere_shift_text(text, _vigenere_key_shifts(key), -1)


def _vigenere_frequency_key(text: str, key_len: int) -> str:
    """Recover one key of length key_len by per-column frequency analysis."""
    letters = [c.lower() for c in text if c.isalpha()]
    key_chars = []
    expected = {c: p / 100.0 for c, p in ENGLISH_FREQ.items()}
    for col in range(key_len):
        column = letters[col::key_len]
        if not column:
            key_chars.append('a')
            continue
        counts = Counter(column)
        best_shift, best_score = 0, None
        for shift in range(26):
            score = 0.0
            for cipher_ch, n in counts.items():
                plain_ch = chr((ord(cipher_ch) - 97 - shift) % 26 + 97)
                exp = expected.get(plain_ch, 0.001) * len(column)
                score += (n - exp) ** 2 / exp  # chi-squared vs English frequencies
            if best_score is None or score < best_score:
                best_shift, best_score = shift, score
        key_chars.append(chr(97 + best_shift))
    return "".join(key_chars)


def try_vigenere(text: str, key: str = None) -> list:
    """Vigenère candidates as (method, plaintext, score, confidence) tuples.

    With a key: decrypt directly with it. Without a key: dictionary-key
    attack over common English words, plus frequency analysis for key
    lengths 1..12. Candidates are ranked by readability/dictionary score.
    """
    candidates = []
    if not text or sum(c.isalpha() for c in text) < 4:
        return candidates

    def _add(method, plaintext):
        r = evaluate_readability(plaintext)
        share = _dictionary_share(plaintext)
        # Reject gibberish: at least half the words must be real dictionary
        # words, whatever the letter-frequency/readability score says.
        if r["is_readable"] and r["score"] >= 0.45 and share >= MIN_DICTIONARY_SHARE:
            score = round(0.6 * share + 0.4 * r["score"], 3)
            candidates.append((method, plaintext, score, r["confidence"]))
        return r

    if key:
        _add(f"Vigenere (Key: {key})", decrypt_vigenere(text, key))
        return candidates

    # Dictionary-key attack
    dict_keys = {k.strip().lower() for k in VIGENERE_DICTIONARY_KEYS if k.strip().isalpha()}
    dict_keys.update(w for w in COMMON_WORDS if w.isalpha() and len(w) >= 3)
    for dict_key in sorted(dict_keys):
        _add(f"Vigenere (Dictionary Key: {dict_key})", decrypt_vigenere(text, dict_key))

    # Frequency analysis (unknown key)
    for key_len in range(1, VIGENERE_MAX_FREQ_KEY_LEN + 1):
        freq_key = _vigenere_frequency_key(text, key_len)
        _add(f"Vigenere (Frequency Analysis, Key Length {key_len})",
             decrypt_vigenere(text, freq_key))

    candidates.sort(key=lambda c: c[2], reverse=True)
    return candidates


# ---------------------------------------------------------------------------
# Rail Fence cipher (spaces are treated as ordinary characters)
# ---------------------------------------------------------------------------

def _rail_pattern(length: int, rails: int) -> list:
    pattern = []
    rail, step = 0, 1
    for _ in range(length):
        pattern.append(rail)
        if rails > 1:
            if rail == 0:
                step = 1
            elif rail == rails - 1:
                step = -1
            rail += step
    return pattern


def encrypt_rail_fence(text: str, rails: int) -> str:
    if not isinstance(rails, int) or rails < 2:
        raise ValueError("Rail Fence requires at least 2 rails.")
    rows = [[] for _ in range(rails)]
    for ch, rail in zip(text, _rail_pattern(len(text), rails)):
        rows[rail].append(ch)
    return "".join("".join(row) for row in rows)


def decrypt_rail_fence(text: str, rails: int) -> str:
    if not isinstance(rails, int) or rails < 2:
        raise ValueError("Rail Fence requires at least 2 rails.")
    if rails >= len(text):
        return text
    pattern = _rail_pattern(len(text), rails)
    counts = Counter(pattern)
    rows, pos = [], 0
    for rail in range(rails):
        rows.append(list(text[pos:pos + counts[rail]]))
        pos += counts[rail]
    out = []
    for rail in pattern:
        out.append(rows[rail].pop(0))
    return "".join(out)


def try_rail_fence(text: str, key: str = None) -> list:
    """Try 2..10 rails (or the single rail count given as key) and rank the
    results by the share of real dictionary words in the plaintext.
    The input is used exactly as given: spaces (including repeats and any
    leading/trailing spaces) are cipher characters, never trimmed/collapsed."""
    candidates = []
    if not text:
        return candidates

    rail_counts = None
    if key is not None and str(key).strip().isdigit():
        n = int(str(key).strip())
        if 2 <= n <= 10:
            rail_counts = [n]
    if rail_counts is None:
        rail_counts = list(range(2, 11))

    scored = []
    for rails in rail_counts:
        if rails >= len(text):
            continue
        plaintext = decrypt_rail_fence(text, rails)
        valid, total = _valid_dictionary_word_count(plaintext)
        r = evaluate_readability(plaintext)
        scored.append((valid, total, rails, plaintext, r))

    # Rank primarily by share of real dictionary words, then by absolute
    # valid-word count, then readability.
    scored.sort(
        key=lambda s: ((s[0] / s[1] if s[1] else 0.0), s[0], s[4]["score"]),
        reverse=True,
    )
    for valid, total, rails, plaintext, r in scored:
        ratio = valid / total if total else 0.0
        if valid < 2 or ratio < MIN_DICTIONARY_SHARE or r["score"] < 0.45:
            continue
        # Blend dictionary-word share into the score so the global ranking
        # also reflects the dictionary-share ranking.
        score = round(0.6 * ratio + 0.4 * r["score"], 3)
        candidates.append((f"Rail Fence (Rails: {rails})", plaintext, score, r["confidence"]))
    return candidates


def _is_mostly_printable(text: str, threshold: float = 0.92) -> bool:
    if not text:
        return False
    return (sum(1 for c in text if c in PRINTABLE_SET) / len(text)) >= threshold


def _decode_utf8_strict(raw: bytes) -> str | None:
    try:
        decoded = raw.decode('utf-8', errors='strict')
        if decoded and _is_mostly_printable(decoded):
            return decoded
    except UnicodeDecodeError:
        return None
    return None


def decode_encodings(text: str) -> list:
    candidates = []
    text_clean = text.strip()
    if not text_clean:
        return candidates

    # 1. Base64 (strict UTF-8 + printable check to avoid binary garbage)
    try:
        if len(text_clean) >= 4 and len(text_clean) % 4 == 0 and re.fullmatch(r'[A-Za-z0-9+/=]+', text_clean):
            raw = base64.b64decode(text_clean.encode('ascii'), validate=True)
            decoded = _decode_utf8_strict(raw)
            if decoded and decoded != text_clean:
                r = evaluate_readability(decoded)
                candidates.append(("Base64", decoded, r["score"], r["confidence"]))
    except Exception:
        pass

    # 2. Base32
    try:
        upper = text_clean.upper()
        if len(upper) >= 8 and len(upper) % 8 == 0 and re.fullmatch(r'[A-Z2-7=]+', upper):
            raw = base64.b32decode(upper.encode('ascii'), casefold=True)
            decoded = _decode_utf8_strict(raw)
            if decoded and decoded != text_clean:
                r = evaluate_readability(decoded)
                candidates.append(("Base32", decoded, r["score"], r["confidence"]))
    except Exception:
        pass

    # 3. Base85 (ASCII85 / RFC 1924)
    try:
        if ' ' not in text_clean and len(text_clean) >= 5:
            raw = base64.b85decode(text_clean.encode('ascii'))
            decoded = _decode_utf8_strict(raw)
            if decoded and decoded != text_clean:
                r = evaluate_readability(decoded)
                if r["score"] >= 0.35:
                    candidates.append(("Base85", decoded, r["score"], r["confidence"]))
    except Exception:
        pass

    # 4. Hex
    try:
        if len(text_clean) >= 4 and len(text_clean) % 2 == 0 and re.fullmatch(r'[0-9a-fA-F]+', text_clean):
            raw = bytes.fromhex(text_clean)
            decoded = _decode_utf8_strict(raw)
            if decoded and decoded != text_clean:
                r = evaluate_readability(decoded)
                candidates.append(("Hex", decoded, r["score"], r["confidence"]))
    except Exception:
        pass

    # 5. Binary
    try:
        if re.fullmatch(r'[01\s]+', text_clean):
            binary_str = re.sub(r'\s+', '', text_clean)
            if len(binary_str) >= 8 and len(binary_str) % 8 == 0:
                byte_array = int(binary_str, 2).to_bytes(len(binary_str) // 8, byteorder='big')
                decoded = _decode_utf8_strict(byte_array)
                if decoded:
                    r = evaluate_readability(decoded)
                    candidates.append(("Binary", decoded, r["score"], r["confidence"]))
    except Exception:
        pass

    # 6. URL Encoding
    try:
        if re.search(r'%[0-9a-fA-F]{2}', text_clean):
            decoded = urllib.parse.unquote(text_clean)
            if decoded != text_clean and _is_mostly_printable(decoded):
                r = evaluate_readability(decoded)
                candidates.append(("URL", decoded, r["score"], r["confidence"]))
    except Exception:
        pass

    # 7. Morse Code
    try:
        if set(text_clean).issubset({'.', '-', ' ', '/'}) and any(c in text_clean for c in '.-'):
            words = re.split(r'\s*/\s*|\s{3,}', text_clean)
            decoded_words = []
            valid_tokens = 0
            total_tokens = 0
            for word in words:
                letters = [l for l in word.strip().split(' ') if l]
                total_tokens += len(letters)
                decoded_letters = []
                for l in letters:
                    if l in MORSE_CODE_DICT:
                        decoded_letters.append(MORSE_CODE_DICT[l])
                        valid_tokens += 1
                decoded_words.append(''.join(decoded_letters))
            decoded = ' '.join(w for w in decoded_words if w)
            if decoded and total_tokens > 0 and (valid_tokens / total_tokens) >= 0.8:
                r = evaluate_readability(decoded)
                candidates.append(("Morse", decoded, max(r["score"], 0.65), max(r["confidence"], 0.75)))
    except Exception:
        pass

    return candidates


def decrypt_classical_ciphers(text: str, key: str = None) -> list:
    candidates = []
    if not text or not text.strip():
        return candidates

    # Skip classical brute-force on long hex hashes or PEM blocks
    t = text.strip()
    if t.startswith("-----BEGIN") or re.fullmatch(r'[0-9a-fA-F]{32,}', t):
        return candidates

    # 1. Caesar / ROT (shifts 1-25)
    for shift in range(1, 26):
        decoded = []
        for c in text:
            if c.isalpha():
                ascii_offset = ord('A') if c.isupper() else ord('a')
                decoded.append(chr((ord(c) - ascii_offset - shift) % 26 + ascii_offset))
            else:
                decoded.append(c)
        dec_str = "".join(decoded)
        r = evaluate_readability(dec_str)
        if r["is_readable"] and r["score"] >= 0.45 and _dictionary_share(dec_str) >= MIN_DICTIONARY_SHARE:
            candidates.append((f"Caesar (Shift {shift})", dec_str, r["score"], r["confidence"]))

    # 2. ROT47
    decoded_rot47 = []
    for c in text:
        o = ord(c)
        if 33 <= o <= 126:
            decoded_rot47.append(chr(33 + ((o - 33 - 47) % 94)))
        else:
            decoded_rot47.append(c)
    rot47_str = "".join(decoded_rot47)
    r = evaluate_readability(rot47_str)
    if r["is_readable"] and r["score"] >= 0.45 and _dictionary_share(rot47_str) >= MIN_DICTIONARY_SHARE:
        candidates.append(("ROT47", rot47_str, r["score"], r["confidence"]))

    # 3. Atbash
    decoded_atbash = []
    for c in text:
        if c.isalpha():
            if c.isupper():
                decoded_atbash.append(chr(ord('Z') - (ord(c) - ord('A'))))
            else:
                decoded_atbash.append(chr(ord('z') - (ord(c) - ord('a'))))
        else:
            decoded_atbash.append(c)
    atbash_str = "".join(decoded_atbash)
    r = evaluate_readability(atbash_str)
    if r["is_readable"] and r["score"] >= 0.45 and _dictionary_share(atbash_str) >= MIN_DICTIONARY_SHARE:
        candidates.append(("Atbash", atbash_str, r["score"], r["confidence"]))

    # 4. Single-byte XOR (try raw UTF-8 bytes and hex-decoded bytes)
    byte_sources = []
    if len(t) >= 4 and len(t) % 2 == 0 and re.fullmatch(r'[0-9a-fA-F]+', t):
        try:
            byte_sources.append(("Hex+", bytes.fromhex(t)))
        except Exception:
            pass
    byte_sources.append(("", text.encode('utf-8', errors='ignore')))

    for prefix, raw in byte_sources:
        for key_byte in range(1, 256):
            dec = _decode_utf8_strict(bytes(b ^ key_byte for b in raw))
            if dec and dec != text:
                prose_ratio = sum(1 for c in dec if c.isalnum() or c.isspace() or c in ".,!?;:'\"-()") / len(dec)
                if prose_ratio < 0.85:
                    continue
                r = evaluate_readability(dec)
                if r["is_readable"] and r["score"] >= 0.55 and _dictionary_share(dec) >= MIN_DICTIONARY_SHARE:
                    candidates.append((f"{prefix}Single-Byte XOR (0x{key_byte:02x})", dec, r["score"], r["confidence"]))

    # 5. Vigenere (direct key if given, else dictionary + frequency attack)
    try:
        candidates.extend(try_vigenere(text, key))
    except ValueError:
        pass  # supplied key has no letters; not a Vigenere key

    # 6. Rail Fence (2-10 rails, spaces kept; ranked by dictionary words)
    candidates.extend(try_rail_fence(text, key))

    return candidates


def try_modern_decrypt(text: str, key: str = None) -> list:
    """Attempt real authenticated decryption for AES-256-GCM when a key is supplied.
    Never invents a decrypted result."""
    results = []
    text_clean = text.strip()
    if not text_clean:
        return results

    # Try real AES-256-GCM decryption when a key/passphrase is provided
    if key and len(text_clean) >= 40 and re.fullmatch(r'[A-Za-z0-9+/=]+', text_clean):
        try:
            plaintext = decrypt_aes_256_gcm(text_clean, key)
            r = evaluate_readability(plaintext)
            # AES-GCM has an authentication tag, so a successful decrypt is cryptographically verified!
            results.append(("AES-256-GCM", plaintext, max(r["score"], 0.99), 1.0))
        except Exception:
            pass

    return results


def sha256_hexdigest(guess: str) -> str:
    return hashlib.sha256(str(guess).encode('utf-8')).hexdigest()


def verify_sha256_guess(digest: str, guess: str = None):
    """Report whether SHA-256(guess) matches digest. None if no guess given."""
    if guess is None:
        return None
    return hmac.compare_digest(sha256_hexdigest(guess), str(digest).strip().lower())


def identify_hash_or_modern(text: str, key: str = None, guess: str = None) -> list:
    candidates = []
    text_clean = text.strip()

    # Check hashes (one-way only)
    if len(text_clean) == 32 and re.fullmatch(r'[0-9a-fA-F]{32}', text_clean):
        candidates.append(("MD5 Hash", "[One-way Hash: Cannot be decrypted, only verified]", 0.0, 1.0))
    elif len(text_clean) == 40 and re.fullmatch(r'[0-9a-fA-F]{40}', text_clean):
        candidates.append(("SHA-1 Hash", "[One-way Hash: Cannot be decrypted, only verified]", 0.0, 1.0))
    elif len(text_clean) == 64 and re.fullmatch(r'[0-9a-fA-F]{64}', text_clean):
        matches = verify_sha256_guess(text_clean, guess)
        if matches is None:
            output = "[One-way Hash: Cannot be decrypted, only verified]"
        else:
            verdict = "MATCH" if matches else "NO MATCH"
            output = (
                "[One-way Hash: Cannot be decrypted, only verified. "
                f"Guess verification: {verdict} "
                f"(SHA-256(guess)={sha256_hexdigest(guess)} vs digest={text_clean.lower()})]"
            )
        candidates.append(("SHA-256 Hash", output, 0.0, 1.0))
    elif len(text_clean) == 128 and re.fullmatch(r'[0-9a-fA-F]{128}', text_clean):
        candidates.append(("SHA-512 Hash", "[One-way Hash: Cannot be decrypted, only verified]", 0.0, 1.0))

    # PEM / RSA header
    if text_clean.startswith("-----BEGIN"):
        candidates.append(("RSA", "[Modern Cipher / PEM Block: User-supplied private key required for RSA decryption]", 0.0, 0.95))

    return candidates


def comprehensive_decrypt(text: str, key: str = None, depth: int = 0, max_depth: int = 2, seen=None, guess: str = None) -> list:
    if seen is None:
        seen = set()

    if depth > max_depth or text in seen:
        return []
    seen.add(text)

    all_candidates = []

    # 0. Real authenticated AES-256-GCM decryption (only succeeds if key is exact & tag verifies)
    if depth == 0 and key:
        modern_ok = try_modern_decrypt(text, key)
        all_candidates.extend(modern_ok)
        if modern_ok:
            # Cryptographically authenticated plaintext found — return highest priority
            return sorted(all_candidates, key=lambda x: x[2], reverse=True)

    # 1. Encodings
    enc_results = decode_encodings(text)
    for name, dec, score, conf in enc_results:
        all_candidates.append((name, dec, score, conf))
        # Layered check (e.g., Base64 -> Caesar, Hex -> Base64, etc.)
        if depth < max_depth and dec not in seen:
            sub_results = comprehensive_decrypt(dec, key, depth + 1, max_depth, seen, guess=guess)
            for sub_name, sub_dec, sub_score, sub_conf in sub_results:
                if sub_score > 0.0:
                    all_candidates.append((f"{name} -> {sub_name}", sub_dec, sub_score, sub_conf))

    # 2. Classical Ciphers (Vigenere uses key directly when supplied)
    class_results = decrypt_classical_ciphers(text, key)
    for name, dec, score, conf in class_results:
        all_candidates.append((name, dec, score, conf))

    # 3. Hashes / Modern informational entries
    if depth == 0:
        modern_info = identify_hash_or_modern(text, key, guess=guess)
        all_candidates.extend(modern_info)

    # Deduplicate by (method, output), keeping highest score
    dedup = {}
    for cand in all_candidates:
        k = (cand[0], cand[1])
        if k not in dedup or cand[2] > dedup[k][2]:
            dedup[k] = cand

    return sorted(dedup.values(), key=lambda x: x[2], reverse=True)
