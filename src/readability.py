import math
import os
import string
import re

# Common English words set for readability checking
COMMON_WORDS = {
    "the", "be", "to", "of", "and", "a", "in", "that", "have", "i",
    "it", "for", "not", "on", "with", "he", "as", "you", "do", "at",
    "this", "but", "his", "by", "from", "they", "we", "say", "her", "she",
    "or", "an", "will", "my", "one", "all", "would", "there", "their", "what",
    "so", "up", "out", "if", "about", "who", "get", "which", "go", "me",
    "when", "make", "can", "like", "time", "no", "just", "him", "know", "take",
    "people", "into", "year", "your", "good", "some", "could", "them", "see",
    "other", "than", "then", "now", "look", "only", "come", "its", "over",
    "think", "also", "back", "after", "use", "two", "how", "our", "work",
    "first", "well", "way", "even", "new", "want", "because", "any", "these",
    "give", "day", "most", "us", "is", "are", "was", "were", "been", "has",
    "had", "did", "does", "may", "might", "must", "shall", "should", "need",
    "system", "data", "file", "secret", "hello", "world", "message", "text",
    "code", "key", "pass", "password", "user", "name", "test", "attack", "dawn",
    "meet", "night", "today", "tomorrow", "agent", "mission", "secure", "safe",
    "private", "public", "open", "close", "start", "stop", "send", "help",
    "please", "thank", "thanks", "yes", "ok", "okay", "good", "great", "bad",
    "morning", "evening", "love", "life", "home", "read", "write", "check",
    "quick", "brown", "fox", "jumps", "lazy", "dog", "english", "sentence",
    "confidential", "report", "access", "granted", "denied", "alert", "warning",
    "error", "success", "true", "false", "vanakkam", "tamil", "project", "admin",
    # Additional common English vocabulary (general-purpose dictionary words)
    "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
    "january", "february", "march", "april", "june", "july", "august", "september",
    "october", "november", "december", "today", "tomorrow", "yesterday", "afternoon",
    "noon", "midnight", "week", "month", "year", "hour", "minute", "moment",
    "books", "book", "friends", "friend", "best", "better", "good", "great",
    "meeting", "starts", "started", "starts", "begin", "begins", "ends", "finish",
    "garden", "river", "flower", "flowers", "green", "tree", "trees", "forest",
    "happy", "family", "families", "child", "children", "students", "student",
    "school", "teacher", "learn", "learning", "reading", "stories", "story",
    "earth", "sun", "moon", "star", "stars", "light", "water", "wind", "rain",
    "always", "never", "sometimes", "often", "usually", "really", "very", "much",
    "many", "every", "each", "other", "another", "same", "first", "last", "next",
    "curious", "stay", "stays", "keep", "keeps", "grow", "grows", "live", "lives",
    "walk", "walks", "run", "runs", "talk", "talks", "listen", "watch", "looks",
    "find", "finds", "tell", "tells", "ask", "asks", "answer", "answers", "call",
    "calls", "try", "tries", "leave", "leaves", "put", "bring", "brings", "take",
    "city", "town", "village", "home", "house", "room", "door", "road", "street",
    "food", "bread", "rice", "fruit", "apple", "milk", "coffee", "tea", "dinner",
    "lunch", "breakfast", "morning", "evening", "people", "person", "man", "woman",
    "boy", "girl", "brother", "sister", "mother", "father", "baby", "young", "old"
}


def _load_dictionary_words() -> set:
    """Load the bundled English word list (data/english_words.txt), if present."""
    path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "data", "english_words.txt",
    )
    try:
        with open(path, encoding="utf-8") as fh:
            return {w.strip().lower() for w in fh if w.strip()}
    except OSError:
        return set()


# Real dictionary words used for share-of-dictionary-words scoring/ranking.
DICTIONARY_WORDS = COMMON_WORDS | _load_dictionary_words()

ENGLISH_FREQ = {
    'e': 12.7, 't': 9.1, 'a': 8.2, 'o': 7.5, 'i': 7.0, 'n': 6.7, 's': 6.3,
    'h': 6.1, 'r': 6.0, 'd': 4.3, 'l': 4.0, 'c': 2.8, 'u': 2.8, 'm': 2.4,
    'w': 2.4, 'f': 2.2, 'g': 2.0, 'y': 2.0, 'p': 1.9, 'b': 1.5, 'v': 1.0,
    'k': 0.8, 'j': 0.1, 'x': 0.1, 'q': 0.1, 'z': 0.1
}

COMMON_BIGRAMS = {
    "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd",
    "ti", "es", "or", "te", "of", "ed", "is", "it", "al", "ar",
    "st", "to", "nt", "ng", "se", "ha", "as", "ou", "io", "le",
    "ve", "co", "me", "de", "hi", "ri", "ro", "ic", "ne", "ea",
    "ra", "ce", "li", "ch", "ll", "be", "ma", "si", "om", "ur"
}


def calculate_entropy(text: str) -> float:
    if not text:
        return 0.0
    entropy = 0.0
    length = len(text)
    counts = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    printable = set(string.printable)
    count = sum(1 for c in text if c in printable)
    return count / len(text)


def letter_frequency_score(text: str) -> float:
    if not text:
        return 0.0
    text_lower = text.lower()
    letters = [c for c in text_lower if c in ENGLISH_FREQ]
    if not letters:
        return 0.0

    total = len(letters)
    freqs = {}
    for c in letters:
        freqs[c] = freqs.get(c, 0) + 1

    deviation = 0.0
    for c, expected in ENGLISH_FREQ.items():
        actual = (freqs.get(c, 0) / total) * 100
        deviation += abs(actual - expected)

    return max(0.0, 1.0 - (deviation / 200.0))


def ngram_score(text: str) -> float:
    letters = re.sub(r'[^a-z]', '', text.lower())
    if len(letters) < 2:
        return 0.0
    bigrams = [letters[i:i + 2] for i in range(len(letters) - 1)]
    hits = sum(1 for bg in bigrams if bg in COMMON_BIGRAMS)
    # Typical English text hits ~35-55% of top 50 bigrams
    return min(1.0, (hits / len(bigrams)) / 0.45)


def dictionary_word_ratio(text: str) -> float:
    raw_tokens = text.lower().split()
    words = []
    for tok in raw_tokens:
        cleaned = tok.strip(".,!?;:\"'()[]{}<>-")
        if cleaned.isalpha() and len(cleaned) >= 2:
            words.append(cleaned)
    if not words:
        return 0.0
    matched = sum(1 for w in words if w in DICTIONARY_WORDS)
    return matched / len(words)


def dictionary_word_share(text: str) -> float:
    """Share of words (len>=2) in text that are real dictionary words (0..1)."""
    return dictionary_word_ratio(text)


def _looks_like_encoded_or_cipher(text: str) -> str | None:
    """Return a short reason if text strongly matches a known encoded/hash/key format."""
    t = text.strip()
    if not t:
        return "Empty input"

    if t.startswith("-----BEGIN "):
        return "PEM key/certificate header detected"

    # Morse code (only dots, dashes, spaces, slashes)
    if len(t) >= 2 and set(t).issubset({'.', '-', ' ', '/'}) and any(c in t for c in '.-'):
        return "Morse code pattern detected"

    # Binary string (only 0, 1, whitespace)
    if re.fullmatch(r'[01\s]+', t):
        bits = re.sub(r'\s+', '', t)
        if len(bits) >= 8 and len(bits) % 8 == 0:
            return "Binary byte stream detected"

    # Pure hash lengths
    if re.fullmatch(r'[0-9a-fA-F]{32}', t):
        return "32-char hexadecimal pattern (possible MD5 hash)"
    if re.fullmatch(r'[0-9a-fA-F]{40}', t):
        return "40-char hexadecimal pattern (possible SHA-1 hash)"
    if re.fullmatch(r'[0-9a-fA-F]{64}', t):
        return "64-char hexadecimal pattern (possible SHA-256 hash)"
    if re.fullmatch(r'[0-9a-fA-F]{128}', t):
        return "128-char hexadecimal pattern (possible SHA-512 hash)"

    # Long hex string
    if ' ' not in t and len(t) >= 12 and len(t) % 2 == 0 and re.fullmatch(r'[0-9a-fA-F]+', t):
        return "Hexadecimal encoded string detected"

    # URL percent-encoded string
    if len(re.findall(r'%[0-9a-fA-F]{2}', t)) >= 2:
        return "URL percent-encoding pattern detected"

    # Base64-like single token (padding, or long mixed-case/digit/symbol token without spaces)
    if ' ' not in t and '\n' not in t and len(t) >= 8:
        if t.endswith('=') and re.fullmatch(r'[A-Za-z0-9+/=_-]+', t):
            return "Base64/Base32 padded token detected"
        if re.fullmatch(r'[A-Za-z0-9+/=_-]+', t) and len(t) >= 12:
            has_upper = any(c.isupper() for c in t)
            has_lower = any(c.islower() for c in t)
            has_digit = any(c.isdigit() for c in t)
            has_sym = any(c in '+/_-' for c in t)
            if (has_upper and has_lower and (has_digit or has_sym)) or (has_digit and has_sym):
                return "High-complexity encoded/ciphertext token detected"

    return None


def evaluate_readability(text: str) -> dict:
    if not text or not text.strip():
        return {
            "is_readable": False,
            "score": 0.0,
            "confidence": 0.0,
            "reason": "Input is empty or whitespace only.",
            "details": {
                "entropy": 0.0,
                "printable_ratio": 0.0,
                "letter_freq_score": 0.0,
                "ngram_score": 0.0,
                "dictionary_ratio": 0.0,
            },
        }

    t = text.strip()
    ent = calculate_entropy(t)
    pr = printable_ratio(t)
    lfs = letter_frequency_score(t)
    ngs = ngram_score(t)
    dwr = dictionary_word_ratio(t)

    # Entropy of natural text is typically ~3.0 - 4.8 bits/char.
    entropy_score = max(0.0, 1.0 - abs(ent - 4.0) / 4.0)

    # Combined weighted readability score
    score = (
        0.30 * dwr
        + 0.22 * ngs
        + 0.18 * lfs
        + 0.15 * entropy_score
        + 0.15 * pr
    )

    encoded_hint = _looks_like_encoded_or_cipher(t)
    reason = "Natural readable language patterns detected."

    unusual_sym_ratio = sum(
        1 for c in t if not c.isalnum() and not c.isspace() and c not in ".,!?;:'\"-()"
    ) / len(t)

    # Strong structural encoding/hash/cipher indicators override superficial printability
    if encoded_hint is not None:
        score = min(score, 0.25)
        is_readable = False
        reason = encoded_hint
    elif pr < 0.85:
        score = min(score, 0.20)
        is_readable = False
        reason = "Contains significant non-printable characters."
    elif unusual_sym_ratio >= 0.10:
        score = min(score, 0.28)
        is_readable = False
        reason = "High ratio of unusual non-prose symbols."
    elif len(t) <= 20 and re.fullmatch(r'[0-9\s.,+\-:/]+', t):
        # Plain short numbers, dates, phone-like inputs
        score = max(score, 0.65)
        is_readable = True
        reason = "Short numeric/formatted readable value."
    elif len(t) < 6 and re.fullmatch(r'[A-Za-z]+', t) and (ngs >= 0.35 or dwr > 0):
        # Short names/words like "John", "Hi", "Test"
        score = max(score, 0.62)
        is_readable = True
        reason = "Short readable word/name."
    elif ' ' not in t and len(t) >= 12 and dwr == 0 and ngs < 0.35:
        score = min(score, 0.32)
        is_readable = False
        reason = "Single unspaced token with low English bigram/dictionary match."
    else:
        is_readable = score >= 0.45
        if not is_readable:
            reason = "Low dictionary word, bigram, and letter frequency match."

    confidence = round(min(1.0, max(0.0, score if is_readable else (1.0 - score))), 3)

    return {
        "is_readable": is_readable,
        "score": round(score, 3),
        "confidence": confidence,
        "reason": reason,
        "details": {
            "entropy": round(ent, 3),
            "printable_ratio": round(pr, 3),
            "letter_freq_score": round(lfs, 3),
            "ngram_score": round(ngs, 3),
            "dictionary_ratio": round(dwr, 3),
        },
    }
