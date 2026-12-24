import os
import time
import base64
import hashlib
import random
from typing import Optional
import pandas as pd
from fastapi import FastAPI, Query, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

from src.automate import auto_process

app = FastAPI(title="Automated Encryption & Decryption - Hacking Dashboard", version="2.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Load Dataset
DATA_PATH = os.path.join(os.path.dirname(__file__), "data", "cryptography_dataset_enhanced.csv")
df_cache = None

def load_dataset():
    global df_cache
    if df_cache is None:
        if os.path.exists(DATA_PATH):
            df_cache = pd.read_csv(DATA_PATH).fillna("N/A")
        else:
            # Fallback dummy df if CSV not found
            df_cache = pd.DataFrame(columns=["Plaintext", "Ciphertext", "Algorithm", "Key"])
    return df_cache

class CryptoRequest(BaseModel):
    text: str
    algorithm: str = "AES"
    key: Optional[str] = None

class DecryptRequest(BaseModel):
    ciphertext: str
    algorithm: str = "AES"
    key: Optional[str] = None
    guess: Optional[str] = None  # optional candidate plaintext for hash verification (e.g. SHA-256)

class AutomateRequest(BaseModel):
    text: str
    key: Optional[str] = None
    mode: str = "auto"  # "auto" | "encrypt" | "decrypt"
    max_depth: int = 2
    guess: Optional[str] = None  # optional candidate plaintext to verify against a hash (e.g. SHA-256)

@app.post("/api/automate")
def automate_crypto(req: AutomateRequest):
    return auto_process(
        text=req.text,
        key=req.key,
        mode=req.mode,
        max_depth=max(1, min(3, req.max_depth)),
        guess=req.guess,
    )

@app.get("/api/stats")
def get_stats():
    df = load_dataset()
    total_records = len(df)
    algo_counts = df["Algorithm"].value_counts().to_dict() if not df.empty else {}
    
    return {
        "total_records": total_records,
        "algorithms": algo_counts,
        "system_status": "SECURE",
        "threat_level": "LOW",
        "active_nodes": 7,
        "cpu_load": f"{random.randint(12, 38)}%",
        "memory_usage": f"{random.randint(41, 68)}%",
        "network_stream": f"{random.randint(120, 450)} KB/s"
    }

@app.get("/api/dataset")
def get_dataset(
    q: Optional[str] = None,
    algorithm: Optional[str] = None,
    page: int = 1,
    limit: int = 15
):
    df = load_dataset()
    if df.empty:
        return {"total": 0, "page": page, "limit": limit, "items": []}
    
    filtered = df
    if algorithm and algorithm != "ALL":
        filtered = filtered[filtered["Algorithm"] == algorithm]
    if q:
        q_lower = q.lower()
        filtered = filtered[
            filtered["Plaintext"].str.lower().str.contains(q_lower, na=False) |
            filtered["Ciphertext"].str.lower().str.contains(q_lower, na=False) |
            filtered["Key"].str.lower().str.contains(q_lower, na=False)
        ]
    
    total = len(filtered)
    start = (page - 1) * limit
    end = start + limit
    page_df = filtered.iloc[start:end]
    
    items = page_df.to_dict(orient="records")
    return {
        "total": total,
        "page": page,
        "limit": limit,
        "items": items
    }

@app.post("/api/encrypt")
def encrypt_text(req: CryptoRequest):
    start_time = time.time()
    text_bytes = req.text.encode("utf-8")
    algo = req.algorithm.upper()
    
    try:
        if algo in ["AES", "FERNET"]:
            key = Fernet.generate_key()
            f = Fernet(key)
            ciphertext = f.encrypt(text_bytes).decode("utf-8")
            key_str = key.decode("utf-8")
        elif algo == "SHA-256":
            digest = hashlib.sha256(text_bytes).hexdigest()
            ciphertext = digest
            key_str = "N/A (One-way Hash)"
        elif algo == "BLOWFISH" or algo == "DES" or algo == "3DES":
            # Using simple simulated or actual symmetric encryption
            key_bytes = hashlib.sha256((req.key or "secure_key_default").encode()).digest()[:16]
            iv = os.urandom(8 if algo != "AES" else 16)
            cipher = Cipher(algorithms.AES(key_bytes[:16]), modes.CFB(iv), backend=default_backend())
            encryptor = cipher.encryptor()
            ct = encryptor.update(text_bytes) + encryptor.finalize()
            ciphertext = base64.b64encode(iv + ct).decode("utf-8")
            key_str = base64.b64encode(key_bytes).decode("utf-8")
        elif algo == "CHACHA20":
            key_bytes = hashlib.sha256((req.key or "chacha_secret").encode()).digest()
            nonce = os.urandom(16)
            cipher = Cipher(algorithms.ChaCha20(key_bytes, nonce), mode=None, backend=default_backend())
            encryptor = cipher.encryptor()
            ct = encryptor.update(text_bytes) + encryptor.finalize()
            ciphertext = base64.b64encode(nonce + ct).decode("utf-8")
            key_str = base64.b64encode(key_bytes).decode("utf-8")
        elif algo == "RC4":
            # XOR pseudo cipher simulation
            k = (req.key or "rc4key").encode()
            ct = bytes([b ^ k[i % len(k)] for i, b in enumerate(text_bytes)])
            ciphertext = base64.b64encode(ct).decode("utf-8")
            key_str = req.key or "rc4key"
        else:
            # Default fallback
            key = Fernet.generate_key()
            f = Fernet(key)
            ciphertext = f.encrypt(text_bytes).decode("utf-8")
            key_str = key.decode("utf-8")
            
        exec_time = round((time.time() - start_time) * 1000, 2)
        return {
            "success": True,
            "algorithm": algo,
            "ciphertext": ciphertext,
            "key": key_str,
            "execution_time_ms": exec_time,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/api/decrypt")
def decrypt_text(req: DecryptRequest):
    start_time = time.time()
    algo = req.algorithm.upper()
    try:
        if algo in ["AES", "FERNET"]:
            f = Fernet(req.key.encode())
            plaintext = f.decrypt(req.ciphertext.encode()).decode("utf-8")
        elif algo == "SHA-256":
            plaintext = "[Cannot decrypt one-way hash. Can verify against target hash.]"
        elif algo == "RC4":
            k = (req.key or "rc4key").encode()
            ct = base64.b64decode(req.ciphertext.encode())
            pt = bytes([b ^ k[i % len(k)] for i, b in enumerate(ct)])
            plaintext = pt.decode("utf-8", errors="ignore")
        else:
            # Generic CFB decrypt attempt
            raw = base64.b64decode(req.ciphertext.encode())
            iv = raw[:16] if len(raw) > 16 else raw[:8]
            ct = raw[len(iv):]
            key_bytes = hashlib.sha256(req.key.encode()).digest()[:16]
            cipher = Cipher(algorithms.AES(key_bytes), modes.CFB(iv), backend=default_backend())
            decryptor = cipher.decryptor()
            pt = decryptor.update(ct) + decryptor.finalize()
            plaintext = pt.decode("utf-8", errors="ignore")
            
        exec_time = round((time.time() - start_time) * 1000, 2)
        return {
            "success": True,
            "algorithm": algo,
            "plaintext": plaintext,
            "execution_time_ms": exec_time,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
        }
    except Exception as e:
        return {
            "success": False,
            "algorithm": algo,
            "plaintext": None,
            "error": f"Decryption failed: {str(e)}. Verify the algorithm and secret key.",
            "execution_time_ms": round((time.time() - start_time) * 1000, 2),
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
        }

@app.get("/api/pipeline/logs")
def get_pipeline_logs():
    actions = [
        "KEY_ROTATION: RSA-2048 master key successfully rotated.",
        "THREAT_SCAN: Zero-day heuristic analysis complete. No intrusions detected.",
        "AUTO_ENCRYPT: Batch of 500 records encrypted using AES-GCM-256.",
        "ENTROPY_CHECK: RNG pool entropy at 99.8% capacity.",
        "CIPHER_SYNC: Node #4 synchronized cryptographic handshake.",
        "DECRYPTION_DAEMON: Validated integrity checksums across dataset partitions."
    ]
    logs = []
    for i in range(8):
        logs.append({
            "id": i + 1,
            "timestamp": time.strftime("%H:%M:%S", time.localtime(time.time() - i * 4)),
            "level": random.choice(["INFO", "SUCCESS", "SECURE", "WARN"]),
            "message": random.choice(actions)
        })
    return {"logs": logs}

@app.get("/", response_class=HTMLResponse)
def serve_dashboard():
    index_path = os.path.join(os.path.dirname(__file__), "templates", "index.html")
    if os.path.exists(index_path):
        with open(index_path, "r", encoding="utf-8") as f:
            return f.read()
    return "Dashboard template missing."

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
