import os
import pickle
import pandas as pd
import numpy as np

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
from sklearn.preprocessing import StandardScaler

# =========================
# Paths
# =========================
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_PATH = os.path.join(BASE_DIR, "data", "final_phishing_dataset.csv")
MODEL_DIR = os.path.join(BASE_DIR, "data", "models")

os.makedirs(MODEL_DIR, exist_ok=True)

# =========================
# Load Dataset
# =========================
df = pd.read_csv(DATA_PATH)
print(f"📄 Dataset shape: {df.shape}")

# =========================
# Features & Label
# =========================
TARGET_COL = "phishing"

X = df.drop(columns=[TARGET_COL])
y = df[TARGET_COL]

# =========================
# Train / Test Split
# =========================
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.25,
    random_state=42,
    stratify=y
)

# =========================
# Scaling (important for consistency)
# =========================
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

# =========================
# Random Forest (Optimized)
# =========================
rf_model = RandomForestClassifier(
    n_estimators=300,          # قوة أعلى
    max_depth=20,              # يمنع overfitting
    min_samples_split=5,
    min_samples_leaf=2,
    class_weight="balanced",   # يقلل false negatives
    random_state=42,
    n_jobs=-1
)

print("\n🚀 Training Optimized Random Forest...")
rf_model.fit(X_train_scaled, y_train)

# =========================
# Evaluation
# =========================
y_pred = rf_model.predict(X_test_scaled)

acc = accuracy_score(y_test, y_pred)
print(f"\n✅ RF Accuracy: {acc:.4f}")
print(classification_report(y_test, y_pred))

# =========================
# Feature Importance
# =========================
importances = pd.Series(
    rf_model.feature_importances_,
    index=X.columns
).sort_values(ascending=False)

print("\n🔍 Top 15 important features:")
print(importances.head(15))

# =========================
# Save Model & Scaler
# =========================
with open(os.path.join(MODEL_DIR, "rf_model.pkl"), "wb") as f:
    pickle.dump(rf_model, f)

with open(os.path.join(MODEL_DIR, "scaler.pkl"), "wb") as f:
    pickle.dump(scaler, f)

print("\n💾 Random Forest model & scaler saved in data/models")


