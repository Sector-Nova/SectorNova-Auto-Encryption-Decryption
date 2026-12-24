import os
from src.identification import train_and_evaluate_models

if __name__ == "__main__":
    csv_path = os.path.join(os.path.dirname(__file__), "data", "cryptography_dataset_enhanced.csv")
    print(f"Training cryptographic algorithm classifier using {csv_path}...")
    results, artifacts = train_and_evaluate_models(csv_path)
    print("Training complete! Model and vectorizer artifacts saved to models/crypto_classifier.pkl")
