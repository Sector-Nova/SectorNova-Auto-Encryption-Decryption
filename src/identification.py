import re
import base64
import os
import pickle
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, confusion_matrix
from xgboost import XGBClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.base import BaseEstimator, TransformerMixin

class TextFeatureExtractor(BaseEstimator, TransformerMixin):
    def fit(self, X, y=None):
        return self
    
    def transform(self, X):
        features = []
        for text in X:
            if not isinstance(text, str):
                text = str(text)
            length = len(text)
            entropy = self._entropy(text)
            alpha_ratio = sum(c.isalpha() for c in text) / max(1, length)
            digit_ratio = sum(c.isdigit() for c in text) / max(1, length)
            special_ratio = sum(not c.isalnum() and not c.isspace() for c in text) / max(1, length)
            has_padding = 1.0 if text.endswith('=') else 0.0
            is_hex = 1.0 if re.match(r'^[0-9a-fA-F]+$', text) else 0.0
            features.append([length, entropy, alpha_ratio, digit_ratio, special_ratio, has_padding, is_hex])
        return np.array(features)
    
    def _entropy(self, text):
        if not text:
            return 0.0
        import math
        counts = {}
        for c in text:
            counts[c] = counts.get(c, 0) + 1
        ent = 0.0
        for count in counts.values():
            p = count / len(text)
            ent -= p * math.log2(p)
        return ent

def rule_based_identify(text: str) -> list:
    candidates = []
    text_str = str(text).strip()
    
    if text_str.startswith("-----BEGIN"):
        candidates.append(("RSA", 0.99))
    if len(text_str) == 64 and re.match(r'^[0-9a-fA-F]{64}$', text_str):
        candidates.append(("SHA-256", 0.95))
    if re.match(r'^[0-9a-fA-F]+$', text_str) and len(text_str) % 2 == 0 and len(text_str) > 10:
        candidates.append(("DES", 0.60))
        candidates.append(("3DES", 0.55))
    if text_str.endswith('=') or (len(text_str) % 4 == 0 and re.match(r'^[A-Za-z0-9+/=]+$', text_str)):
        candidates.append(("AES", 0.70))
        candidates.append(("Blowfish", 0.65))
        candidates.append(("ChaCha20", 0.65))
        candidates.append(("RC4", 0.60))
        
    return candidates

def train_and_evaluate_models(csv_path: str):
    if not os.path.exists(csv_path):
        raise FileNotFoundError(f"Dataset not found at {csv_path}")
    
    df = pd.read_csv(csv_path).dropna(subset=['Ciphertext', 'Algorithm'])
    X = df['Ciphertext'].astype(str)
    y = df['Algorithm']
    
    le = LabelEncoder()
    y_encoded = le.fit_transform(y)
    
    X_train, X_test, y_train, y_test = train_test_split(X, y_encoded, test_size=0.2, random_state=42, stratify=y_encoded)
    
    # Feature engineering pipeline
    # We combine character n-gram TF-IDF and statistical features
    from sklearn.compose import ColumnTransformer
    
    # Simple vectorizer on text
    vectorizer = TfidfVectorizer(analyzer='char', ngram_range=(2, 4), max_features=1000)
    X_train_tfidf = vectorizer.fit_transform(X_train)
    X_test_tfidf = vectorizer.transform(X_test)
    
    extractor = TextFeatureExtractor()
    X_train_feats = extractor.transform(X_train)
    X_test_feats = extractor.transform(X_test)
    
    from scipy.sparse import hstack
    X_train_combined = hstack([X_train_tfidf, X_train_feats])
    X_test_combined = hstack([X_test_tfidf, X_test_feats])
    
    models = {
        "Linear Baseline (LogisticRegression)": LogisticRegression(max_iter=1000, random_state=42),
        "Random Forest": RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1),
        "XGBoost": XGBClassifier(n_estimators=100, random_state=42, eval_metric='mlogloss')
    }
    
    results = {}
    best_model = None
    best_f1 = 0.0
    
    print("=== MODEL EVALUATION REPORT ===")
    unique_classes = np.unique(y_test)
    chance_level = 1.0 / len(unique_classes)
    print(f"Chance-level baseline accuracy: {chance_level:.4f}\n")
    
    for name, model in models.items():
        model.fit(X_train_combined, y_train)
        y_pred = model.predict(X_test_combined)
        acc = accuracy_score(y_test, y_pred)
        f1 = f1_score(y_test, y_pred, average='macro')
        cm = confusion_matrix(y_test, y_pred)
        
        results[name] = {
            "accuracy": acc,
            "macro_f1": f1,
            "confusion_matrix": cm,
            "model": model
        }
        print(f"Model: {name}")
        print(f"  Accuracy:  {acc:.4f}")
        print(f"  Macro F1:  {f1:.4f}")
        print("-" * 40)
        
        if f1 > best_f1:
            best_f1 = f1
            best_model = model
            best_name = name
            
    print(f"\nBest Model: {best_name} with Macro F1: {best_f1:.4f}")
    
    # Save artifacts
    artifacts = {
        "model": best_model,
        "vectorizer": vectorizer,
        "label_encoder": le,
        "extractor": extractor
    }
    os.makedirs("models", exist_ok=True)
    with open("models/crypto_classifier.pkl", "wb") as f:
        pickle.dump(artifacts, f)
        
    return results, artifacts

def identify_cipher(text: str, model_artifacts=None) -> list:
    rule_results = rule_based_identify(text)
    
    # Load model if available
    artifacts = model_artifacts
    if artifacts is None and os.path.exists("models/crypto_classifier.pkl"):
        with open("models/crypto_classifier.pkl", "rb") as f:
            artifacts = pickle.load(f)
            
    ml_candidates = []
    if artifacts is not None:
        model = artifacts["model"]
        vectorizer = artifacts["vectorizer"]
        le = artifacts["label_encoder"]
        extractor = artifacts["extractor"]
        
        X_tfidf = vectorizer.transform([text])
        X_feats = extractor.transform([text])
        from scipy.sparse import hstack
        X_comb = hstack([X_tfidf, X_feats])
        
        probs = model.predict_proba(X_comb)[0]
        top_indices = np.argsort(probs)[::-1][:3]
        for idx in top_indices:
            algo = le.inverse_transform([idx])[0]
            conf = float(probs[idx])
            ml_candidates.append((algo, conf))
            
    # Combine rule-based and ML candidates, deduplicating
    combined = {}
    for algo, conf in rule_results:
        combined[algo] = max(combined.get(algo, 0.0), conf)
    for algo, conf in ml_candidates:
        combined[algo] = max(combined.get(algo, 0.0), conf * 0.9) # slight weight for ML
        
    sorted_candidates = sorted(combined.items(), key=lambda x: x[1], reverse=True)
    return sorted_candidates[:3]
