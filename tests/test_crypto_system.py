import base64
import hashlib
import pytest
from src.readability import evaluate_readability
from src.encryption import encrypt_aes_256_gcm, decrypt_aes_256_gcm
from src.identification import identify_cipher
from src.decryption import (
    comprehensive_decrypt, decode_encodings,
    decrypt_vigenere, encrypt_vigenere, try_vigenere,
    decrypt_rail_fence, encrypt_rail_fence, try_rail_fence,
    identify_hash_or_modern, verify_sha256_guess,
)
from src.automate import auto_process


def test_readability_detector():
    readable_text = "Hello world! This is a readable English sentence for testing readability."
    res = evaluate_readability(readable_text)
    assert res["is_readable"] is True
    assert res["score"] > 0.5

    garbage_text = "x9qZ#$@!vK8z!mQz9910aZvxk"
    res_garbage = evaluate_readability(garbage_text)
    assert res_garbage["is_readable"] is False
    assert res_garbage["score"] < 0.45

    b64_text = base64.b64encode(b"Secret message hidden inside base64").decode("utf-8")
    assert evaluate_readability(b64_text)["is_readable"] is False


def test_aes_round_trip():
    plaintext = "Confidential military intelligence data 12345!"
    passphrase = "SecureMasterKey2026!"

    enc = encrypt_aes_256_gcm(plaintext, passphrase)
    assert enc["success"] is True

    decrypted = decrypt_aes_256_gcm(enc["ciphertext"], passphrase)
    assert decrypted == plaintext


def test_aes_wrong_key():
    plaintext = "Secret password asset."
    passphrase = "CorrectKey123"
    wrong_passphrase = "WrongKey999"

    enc = encrypt_aes_256_gcm(plaintext, passphrase)

    with pytest.raises(Exception):
        decrypt_aes_256_gcm(enc["ciphertext"], wrong_passphrase)


def test_encodings_decryption():
    original = "SecretMessage"
    b64 = base64.b64encode(original.encode("utf-8")).decode("utf-8")

    candidates = decode_encodings(b64)
    assert len(candidates) > 0
    assert any(c[0] == "Base64" and c[1] == original for c in candidates)

    hex_str = b"Hello secret world".hex()
    hex_candidates = decode_encodings(hex_str)
    assert any(c[0] == "Hex" and c[1] == "Hello secret world" for c in hex_candidates)

    morse = ".... . .-.. .-.. --- / .-- --- .-. .-.. -.."
    morse_candidates = decode_encodings(morse)
    assert any(c[0] == "Morse" and c[1] == "hello world" for c in morse_candidates)


def test_layered_decryption():
    original = "Attack at dawn"
    # Caesar shift 3 -> Base64
    caesar = "".join(
        chr((ord(c) - (65 if c.isupper() else 97) + 3) % 26 + (65 if c.isupper() else 97))
        if c.isalpha()
        else c
        for c in original
    )
    layered = base64.b64encode(caesar.encode("utf-8")).decode("utf-8")

    results = comprehensive_decrypt(layered, max_depth=2)
    assert len(results) > 0
    assert any(r[1] == original for r in results)


def test_identification():
    sha256_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    cands = identify_cipher(sha256_hash)
    assert any(c[0] == "SHA-256" for c in cands)

    rsa_key = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...\n-----END PUBLIC KEY-----"
    cands_rsa = identify_cipher(rsa_key)
    assert any(c[0] == "RSA" for c in cands_rsa)


def test_auto_encrypt_and_reverse_decrypt():
    plaintext = "The quick brown fox jumps over the lazy dog."
    passphrase = "AutoPassphrase2026!"

    # Step 1: Readable text -> auto encrypt
    enc_res = auto_process(plaintext, key=passphrase)
    assert enc_res["success"] is True
    assert enc_res["action"] == "ENCRYPT"
    assert enc_res["algorithm"] == "AES-256-GCM"
    ciphertext = enc_res["output"]
    assert ciphertext and ciphertext != plaintext

    # Step 2: Paste ciphertext back with same key -> auto decrypt
    dec_res = auto_process(ciphertext, key=passphrase)
    assert dec_res["success"] is True
    assert dec_res["action"] == "DECRYPT"
    assert dec_res["algorithm"] == "AES-256-GCM"
    assert dec_res["output"] == plaintext

    # Step 3: Without key -> honest failure (never invents output)
    nokey_res = auto_process(ciphertext, key=None)
    assert nokey_res["action"] == "FAILED"
    assert nokey_res["output"] is None
    assert "key" in nokey_res["reason"].lower()

    # Step 4: Wrong key -> honest failure
    wrong_res = auto_process(ciphertext, key="TotallyWrongKey!")
    assert wrong_res["action"] == "FAILED"
    assert wrong_res["output"] is None


def test_auto_decrypt_layered_and_hash_and_garbage():
    # Layered Base64(Caesar("Attack at dawn"))
    caesar = "Dwwdfn dw gdzq"
    layered = base64.b64encode(caesar.encode("utf-8")).decode("utf-8")
    res = auto_process(layered)
    assert res["action"] == "DECRYPT"
    assert res["output"] == "Attack at dawn"
    assert len(res["top_predictions"]) > 0

    # SHA-256 hash -> identify only
    sha256_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    hash_res = auto_process(sha256_hash)
    assert hash_res["action"] == "IDENTIFY_ONLY"
    assert hash_res["algorithm"] == "SHA-256 Hash"
    assert hash_res["output"] is None

    # Random garbage -> honest failure
    garbage_res = auto_process("x9qZ#$@!vK8z!mQz9910aZvxk")
    assert garbage_res["action"] == "FAILED"
    assert garbage_res["output"] is None


def test_auto_generated_key_round_trip():
    res = auto_process("Hello world this is a secret automated message.")
    assert res["action"] == "ENCRYPT"
    assert res["generated_key"] is not None

    dec = auto_process(res["output"], key=res["generated_key"])
    assert dec["action"] == "DECRYPT"
    assert dec["output"] == "Hello world this is a secret automated message."


def test_vigenere_with_supplied_key():
    ciphertext = "Uui svbpetw qrktzqk fzaiww bt Mfqhne mfurvtg"
    expected = "Our project meeting starts on Monday morning"

    # Key given -> used directly
    assert decrypt_vigenere(ciphertext, "garden") == expected
    assert encrypt_vigenere(expected, "garden") == ciphertext

    results = comprehensive_decrypt(ciphertext, key="garden")
    assert any(r[1] == expected for r in results)

    res = auto_process(ciphertext, key="garden")
    assert res["action"] == "DECRYPT"
    assert res["output"] == expected


def test_vigenere_without_key_dictionary_and_frequency_attack():
    ciphertext = "Uui svbpetw qrktzqk fzaiww bt Mfqhne mfurvtg"
    expected = "Our project meeting starts on Monday morning"

    candidates = try_vigenere(ciphertext)
    assert any(c[1] == expected for c in candidates)

    res = auto_process(ciphertext)
    assert res["action"] == "DECRYPT"
    assert res["output"] == expected


def test_rail_fence_keeps_spaces_and_ranks_by_dictionary_words():
    ciphertext = "Bsersrdok r u etfinsoaob e"
    expected = "Books are our best friends"

    assert decrypt_rail_fence(ciphertext, 3) == expected
    assert encrypt_rail_fence(expected, 3) == ciphertext

    # Brute force 2..10 rails; correct result must be the top-ranked candidate
    candidates = try_rail_fence(ciphertext)
    assert candidates and candidates[0][1] == expected
    assert "Rail Fence" in candidates[0][0]

    res = auto_process(ciphertext)
    assert res["action"] == "DECRYPT"
    assert res["output"] == expected


def test_rail_fence_double_space_dictionary_share_and_algorithm_labels():
    # Note the double space inside the ciphertext: spaces are cipher
    # characters and must never be trimmed or collapsed.
    ciphertext = "G ibdsnueodhbt ul  togftroasiar u"
    expected = "Good habits build a strong future"

    assert decrypt_rail_fence(ciphertext, 3) == expected
    assert encrypt_rail_fence(expected, 3) == ciphertext  # exact, incl. double space

    # Ranked by share of real dictionary words; top candidate is Rail Fence.
    candidates = try_rail_fence(ciphertext)
    assert candidates and candidates[0][0] == "Rail Fence (Rails: 3)"
    assert candidates[0][1] == expected

    results = comprehensive_decrypt(ciphertext)
    assert results and results[0][1] == expected
    assert "Rail Fence" in results[0][0]

    res = auto_process(ciphertext)
    assert res["action"] == "DECRYPT"
    assert res["output"] == expected
    assert "Rail Fence" in res["algorithm"]
    # Every candidate is labelled with the algorithm that produced it.
    assert res["candidates"] and all(c.get("method") for c in res["candidates"])
    assert "Rail Fence" in res["candidates"][0]["method"]

    # Repeated/leading/trailing spaces survive a round trip untouched.
    for text, rails in [("a  b   c d ", 4), ("Books are our best friends", 7)]:
        assert decrypt_rail_fence(encrypt_rail_fence(text, rails), rails) == text
    trailing = encrypt_rail_fence("Books are our best friends", 7)
    assert trailing.endswith(" ")
    assert auto_process(trailing)["output"] == "Books are our best friends"

    # Below the dictionary-share threshold: no candidate, honest failure
    # instead of presenting gibberish as an answer.
    assert try_rail_fence("Z ikreawxomvng we  txurgthabwme w") == []
    failed = auto_process("x9qZ#$@!vK8z!mQz9910aZvxk")
    assert failed["action"] == "FAILED"
    assert failed["output"] is None


def test_aes_256_gcm_spec_vector_and_clear_errors():
    # salt(16) + nonce(12) + ciphertext + tag(16), PBKDF2-HMAC-SHA256 x200000
    ciphertext = (
        "hArQWEM8nPT1wVqGkc5YsIcKjb9hcfSfBdYGwjlzh3edB+PmLoYcpOaQ5GX9rpadmhHjjslexTG6hPR88Z3I"
    )
    assert decrypt_aes_256_gcm(ciphertext, "test123") == "Stay curious always"

    with pytest.raises(ValueError, match="Missing key"):
        decrypt_aes_256_gcm(ciphertext, None)
    with pytest.raises(ValueError, match="Missing key"):
        decrypt_aes_256_gcm(ciphertext, "")
    with pytest.raises(ValueError, match="wrong key"):
        decrypt_aes_256_gcm(ciphertext, "not-the-passphrase")
    with pytest.raises(ValueError, match="Invalid format"):
        decrypt_aes_256_gcm("!!!not base64!!!", "test123")
    with pytest.raises(ValueError, match="Invalid format"):
        decrypt_aes_256_gcm(base64.b64encode(b"too short").decode(), "test123")


def test_sha256_identified_as_hash_with_guess_verification():
    digest = hashlib.sha256("correct horse battery staple".encode()).hexdigest()

    info = identify_hash_or_modern(digest, guess="correct horse battery staple")
    assert any(c[0] == "SHA-256 Hash" and "MATCH" in c[1] for c in info)
    assert verify_sha256_guess(digest, "correct horse battery staple") is True
    assert verify_sha256_guess(digest, "wrong guess") is False
    assert verify_sha256_guess(digest) is None

    res = auto_process(digest, guess="correct horse battery staple")
    assert res["action"] == "IDENTIFY_ONLY"
    assert res["algorithm"] == "SHA-256 Hash"
    assert res["output"] is None
    assert res["guess_matches"] is True

    res_bad = auto_process(digest, guess="wrong guess")
    assert res_bad["action"] == "IDENTIFY_ONLY"
    assert res_bad["guess_matches"] is False


def test_api_automate_endpoint():
    from fastapi.testclient import TestClient
    from main import app

    client = TestClient(app)

    r1 = client.post("/api/automate", json={"text": "Hello world this is a readable message."})
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["action"] == "ENCRYPT"

    r2 = client.post("/api/automate", json={"text": d1["output"], "key": d1["generated_key"]})
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["action"] == "DECRYPT"
    assert d2["output"] == "Hello world this is a readable message."
