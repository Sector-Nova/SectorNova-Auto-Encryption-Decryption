import os
import base64
import binascii
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.backends import default_backend

# AES-256-GCM payload format (Base64): salt(16) + nonce(12) + ciphertext + tag(16)
# Key derivation: PBKDF2-HMAC-SHA256, 200000 iterations, 32-byte (256-bit) key.
PBKDF2_ITERATIONS = 200_000
SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16  # appended to the ciphertext by AESGCM
MIN_PAYLOAD_LEN = SALT_LEN + NONCE_LEN + TAG_LEN  # empty plaintext


def derive_key(passphrase: str, salt: bytes) -> bytes:
    if not passphrase:
        raise ValueError("Missing key: a passphrase is required for AES-256-GCM key derivation.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,  # 256 bits for AES-256
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
        backend=default_backend()
    )
    return kdf.derive(passphrase.encode('utf-8'))


def encrypt_aes_256_gcm(plaintext: str, passphrase: str) -> dict:
    if not passphrase:
        raise ValueError("Missing key: a passphrase is required to encrypt with AES-256-GCM.")
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)  # 96-bit nonce recommended for GCM
    key = derive_key(passphrase, salt)

    aesgcm = AESGCM(key)
    # AESGCM appends the 16-byte authentication tag to the ciphertext.
    ciphertext_bytes = aesgcm.encrypt(nonce, plaintext.encode('utf-8'), None)

    # Pack salt + nonce + ciphertext(+tag) into a single payload and base64 encode
    payload = salt + nonce + ciphertext_bytes
    encoded_payload = base64.b64encode(payload).decode('utf-8')

    return {
        "algorithm": "AES-256-GCM",
        "ciphertext": encoded_payload,
        "salt_hex": salt.hex(),
        "nonce_hex": nonce.hex(),
        "success": True
    }


def decrypt_aes_256_gcm(encoded_payload: str, passphrase: str) -> str:
    if not passphrase:
        raise ValueError("Missing key: a passphrase is required to decrypt AES-256-GCM data.")
    if not encoded_payload or not str(encoded_payload).strip():
        raise ValueError("Invalid format: empty ciphertext; expected Base64 salt(16) + nonce(12) + ciphertext + tag(16).")

    try:
        payload = base64.b64decode(str(encoded_payload).strip().encode('utf-8'), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"Invalid format: ciphertext is not valid Base64 ({exc}).") from exc

    if len(payload) < MIN_PAYLOAD_LEN:
        raise ValueError(
            f"Invalid format: payload too short ({len(payload)} bytes); "
            f"expected salt(16) + nonce(12) + ciphertext + tag(16), at least {MIN_PAYLOAD_LEN} bytes."
        )

    salt = payload[:SALT_LEN]
    nonce = payload[SALT_LEN:SALT_LEN + NONCE_LEN]
    ciphertext_bytes = payload[SALT_LEN + NONCE_LEN:]

    key = derive_key(passphrase, salt)
    aesgcm = AESGCM(key)
    try:
        plaintext_bytes = aesgcm.decrypt(nonce, ciphertext_bytes, None)
    except InvalidTag as exc:
        raise ValueError(
            "Decryption failed: wrong key/passphrase or corrupted ciphertext "
            "(AES-256-GCM authentication tag verification failed)."
        ) from exc
    except Exception as exc:
        raise ValueError(f"Decryption failed: wrong key/passphrase or corrupted ciphertext ({exc}).") from exc

    try:
        return plaintext_bytes.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise ValueError("Decryption failed: wrong key/passphrase produced non-UTF-8 plaintext.") from exc
