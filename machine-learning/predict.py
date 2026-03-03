import joblib
import pandas as pd
import sys
import json

# Load trained model
model = joblib.load("model.pkl")

# Define feature order 
FEATURE_COLUMNS = [
    "open_count",
    "read_count",
    "write_count",
    "exec_count",
    "delete_count",
    "chmod_count",
    "privilege_used",
    "bulk_operation"
]

def predict_intrusion(input_dict):
    # Convert input dict to DataFrame with correct column order
    features_df = pd.DataFrame([input_dict])[FEATURE_COLUMNS]

    prediction = model.predict(features_df)
    probability = None

    # If model supports probability (like SVM with probability=True)
    if hasattr(model, "predict_proba"):
        probability = model.predict_proba(features_df)[0][1]

    return int(prediction[0]), probability

if __name__ == "__main__":
    try:
        input_data = json.loads(sys.argv[1])

        result, confidence = predict_intrusion(input_data)

        response = {
            "prediction": int(result),
            "label": "Ransomware" if result == 1 else "Normal",
            "confidence": float(confidence) if confidence is not None else None
        }

  
        print(json.dumps(response))

    except Exception as e:
        error_response = {
            "error": str(e)
        }
        print(json.dumps(error_response))
