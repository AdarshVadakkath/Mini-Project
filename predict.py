"""
HIDS Predictor
--------------
Loads trained model and scaler, predicts intrusion from feature dict.
Handles both RF (no scaling) and SVM (needs scaling) automatically.
"""

import joblib
import pandas as pd
import sys
import json
import os

FEATURE_COLUMNS = [
    "open_count", "read_count", "write_count", "exec_count",
    "delete_count", "chmod_count", "privilege_used", "bulk_operation"
]

# Load model
model = joblib.load("model.pkl")

# Load scaler if SVM is active model
scaler = None
model_type = "rf"
if os.path.exists("model_type.txt"):
    with open("model_type.txt") as f:
        model_type = f.read().strip()

if model_type == "svm" and os.path.exists("scaler.pkl"):
    scaler = joblib.load("scaler.pkl")

def predict_intrusion(input_dict):
    features_df = pd.DataFrame([input_dict])[FEATURE_COLUMNS]

    if scaler is not None:
        features_scaled = scaler.transform(features_df)
        prediction  = model.predict(features_scaled)
        probability = model.predict_proba(features_scaled)[0][1] if hasattr(model, "predict_proba") else None
    else:
        prediction  = model.predict(features_df)
        probability = model.predict_proba(features_df)[0][1] if hasattr(model, "predict_proba") else None

    return int(prediction[0]), probability

if __name__ == "__main__":
    try:
        input_data = json.loads(sys.argv[1])
        result, confidence = predict_intrusion(input_data)
        response = {
            "prediction": int(result),
            "label": "INTRUSION DETECTED" if result == 1 else "Normal",
            "confidence": float(confidence) if confidence is not None else None,
            "model_used": model_type.upper()
        }
        print(json.dumps(response))
    except Exception as e:
        print(json.dumps({"error": str(e)}))
