import os
import pickle
import numpy as np
from ..utils.url_features import extract_features

MODEL_DIR = os.path.join("data", "models")
MODEL_FILE = os.path.join(MODEL_DIR, "rf_model.pkl")
SCALER_FILE = os.path.join(MODEL_DIR, "scaler.pkl")

# Load model and scaler
with open(MODEL_FILE, "rb") as f:
    rf_model = pickle.load(f)

with open(SCALER_FILE, "rb") as f:
    scaler = pickle.load(f)

def predict_url(url):
    """Return prediction dict with class, probability and risk level"""
    features = extract_features(url)
    X = scaler.transform([features])
    prob = rf_model.predict_proba(X)[0][1]  # probability for class 1 (phishing)
    pred_class = int(rf_model.predict(X)[0])

    # Define risk level
    if prob >= 0.85:
        risk = "dangerous"
    elif prob >= 0.5:
        risk = "suspicious"
    else:
        risk = "safe"

    return {
        "prediction": pred_class,
        "probability": float(prob),
        "risk": risk
    }
