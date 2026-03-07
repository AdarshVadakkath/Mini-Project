"""
HIDS Model Trainer
------------------
Trains and evaluates both SVM and Random Forest classifiers.
Saves the best model. Generates evaluation report.
"""

import pandas as pd
import numpy as np
import joblib
import os
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import SVC
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (
    accuracy_score, classification_report,
    confusion_matrix, roc_auc_score
)

# ─────────────────────────────────────────────
# Load Dataset
# ─────────────────────────────────────────────
df = pd.read_csv("dataset.csv")

X = df.drop("label", axis=1)
y = df["label"]

FEATURE_COLUMNS = list(X.columns)

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

print("=" * 55)
print("  HIDS — Model Training")
print("=" * 55)
print(f"  Total samples  : {len(df)}")
print(f"  Training set   : {len(X_train)}")
print(f"  Test set       : {len(X_test)}")
print(f"  Features       : {FEATURE_COLUMNS}")
print("=" * 55)

# ─────────────────────────────────────────────
# Scale features (important for SVM)
# ─────────────────────────────────────────────
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled  = scaler.transform(X_test)

# Save scaler — needed in predict.py for live data
joblib.dump(scaler, "scaler.pkl")

# ─────────────────────────────────────────────
# Train Random Forest
# ─────────────────────────────────────────────
print("\n[1/2] Training Random Forest...")
rf = RandomForestClassifier(
    n_estimators=100,
    max_depth=10,
    min_samples_split=5,
    random_state=42
)
rf.fit(X_train, y_train)  # RF doesn't need scaling
rf_pred = rf.predict(X_test)
rf_acc  = accuracy_score(y_test, rf_pred)
rf_auc  = roc_auc_score(y_test, rf.predict_proba(X_test)[:, 1])
rf_cv   = cross_val_score(rf, X, y, cv=5, scoring='accuracy').mean()

print(f"\n  Random Forest Results:")
print(f"  Accuracy        : {rf_acc:.4f}")
print(f"  ROC-AUC Score   : {rf_auc:.4f}")
print(f"  5-Fold CV Acc   : {rf_cv:.4f}")
print(f"\n  Classification Report:")
print(classification_report(y_test, rf_pred,
      target_names=["Normal", "Intrusion"]))

print("  Confusion Matrix:")
cm = confusion_matrix(y_test, rf_pred)
print(f"  TN={cm[0][0]}  FP={cm[0][1]}")
print(f"  FN={cm[1][0]}  TP={cm[1][1]}")

print("\n  Feature Importances (Random Forest):")
importances = rf.feature_importances_
for feat, imp in sorted(zip(FEATURE_COLUMNS, importances),
                         key=lambda x: -x[1]):
    bar = "█" * int(imp * 40)
    print(f"  {feat:<20} {bar} {imp:.4f}")

# ─────────────────────────────────────────────
# Train SVM
# ─────────────────────────────────────────────
print("\n[2/2] Training SVM...")
svm = SVC(kernel='rbf', probability=True, C=1.0, gamma='scale', random_state=42)
svm.fit(X_train_scaled, y_train)
svm_pred = svm.predict(X_test_scaled)
svm_acc  = accuracy_score(y_test, svm_pred)
svm_auc  = roc_auc_score(y_test, svm.predict_proba(X_test_scaled)[:, 1])
svm_cv   = cross_val_score(svm, scaler.transform(X), y, cv=5, scoring='accuracy').mean()

print(f"\n  SVM Results:")
print(f"  Accuracy        : {svm_acc:.4f}")
print(f"  ROC-AUC Score   : {svm_auc:.4f}")
print(f"  5-Fold CV Acc   : {svm_cv:.4f}")
print(f"\n  Classification Report:")
print(classification_report(y_test, svm_pred,
      target_names=["Normal", "Intrusion"]))

# ─────────────────────────────────────────────
# Save both models + pick best
# ─────────────────────────────────────────────
joblib.dump(rf,  "model_rf.pkl")
joblib.dump(svm, "model_svm.pkl")

print("\n" + "=" * 55)
print("  Model Comparison")
print("=" * 55)
print(f"  Random Forest  — Accuracy: {rf_acc:.4f}  AUC: {rf_auc:.4f}")
print(f"  SVM            — Accuracy: {svm_acc:.4f}  AUC: {svm_auc:.4f}")

# Use AUC as tiebreaker (better than raw accuracy for imbalanced data)
if rf_auc >= svm_auc:
    joblib.dump(rf, "model.pkl")
    # Save flag so predict.py knows if scaling is needed
    with open("model_type.txt", "w") as f:
        f.write("rf")
    print(f"\n  ✔ Random Forest selected as active model (model.pkl)")
else:
    joblib.dump(svm, "model.pkl")
    with open("model_type.txt", "w") as f:
        f.write("svm")
    print(f"\n  ✔ SVM selected as active model (model.pkl)")

print("\n  Saved: model.pkl, model_rf.pkl, model_svm.pkl, scaler.pkl")
print("=" * 55)
print("\n  Training complete. Run monitor.py to start detection.")
