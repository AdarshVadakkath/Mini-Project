"""
HIDS Model Trainer — Fixed v2
------------------------------
Fixes applied:
1. Pipeline: scaler baked into model.pkl — no more manual scaling in log_parser
2. bulk_operation threshold raised to match log_parser.py logic (open > 20 → bulk=1)
   Previously dataset had bulk=0 for all normal samples, even high-open ones,
   creating a perfect-but-wrong signal. Now dataset is regenerated to reflect
   the same threshold log_parser actually uses.
"""

import pandas as pd
import numpy as np
import joblib
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import SVC
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.metrics import (
    accuracy_score, classification_report,
    confusion_matrix, roc_auc_score
)

# ─────────────────────────────────────────────
# Load Dataset
# ─────────────────────────────────────────────
df = pd.read_csv("dataset.csv")

# ── FIX: Recompute bulk_operation to match log_parser.py's actual logic ──
# log_parser sets bulk_operation=1 when open_count > 20.
# The original dataset had bulk=0 even for normal samples with open_count > 20,
# meaning the model learned bulk=1 as a near-perfect intrusion signal.
# This caused any idle system with >20 opens to trigger a false alert.
df["bulk_operation"] = (df["open_count"] > 20).astype(int)

X = df.drop("label", axis=1)
y = df["label"]
FEATURE_COLUMNS = list(X.columns)

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

print("=" * 55)
print("  HIDS — Model Training (Fixed v2)")
print("=" * 55)
print(f"  Total samples  : {len(df)}")
print(f"  Training set   : {len(X_train)}")
print(f"  Test set       : {len(X_test)}")
print(f"  Features       : {FEATURE_COLUMNS}")
print(f"\n  Bulk operation distribution after fix:")
print(f"  Normal    bulk=1: {df[(df.label==0)&(df.bulk_operation==1)].shape[0]}")
print(f"  Intrusion bulk=1: {df[(df.label==1)&(df.bulk_operation==1)].shape[0]}")
print("=" * 55)

# ─────────────────────────────────────────────
# Build Pipelines — scaler baked in for both
# ─────────────────────────────────────────────
rf_pipeline = Pipeline([
    ("scaler", StandardScaler()),
    ("model",  RandomForestClassifier(
        n_estimators=100, max_depth=10,
        min_samples_split=5, random_state=42
    ))
])

svm_pipeline = Pipeline([
    ("scaler", StandardScaler()),
    ("model",  SVC(
        kernel='rbf', probability=True,
        C=1.0, gamma='scale', random_state=42
    ))
])

# ─────────────────────────────────────────────
# Train Random Forest
# ─────────────────────────────────────────────
print("\n[1/2] Training Random Forest Pipeline...")
rf_pipeline.fit(X_train, y_train)
rf_pred = rf_pipeline.predict(X_test)
rf_prob = rf_pipeline.predict_proba(X_test)[:, 1]
rf_acc  = accuracy_score(y_test, rf_pred)
rf_auc  = roc_auc_score(y_test, rf_prob)
rf_cv   = cross_val_score(rf_pipeline, X, y, cv=5, scoring='accuracy').mean()

print(f"\n  Random Forest Results:")
print(f"  Accuracy      : {rf_acc:.4f}")
print(f"  ROC-AUC       : {rf_auc:.4f}")
print(f"  5-Fold CV Acc : {rf_cv:.4f}")
print(f"\n  Classification Report:")
print(classification_report(y_test, rf_pred, target_names=["Normal", "Intrusion"]))
cm = confusion_matrix(y_test, rf_pred)
print(f"  Confusion Matrix: TN={cm[0][0]}  FP={cm[0][1]}  FN={cm[1][0]}  TP={cm[1][1]}")

print("\n  Feature Importances:")
importances = rf_pipeline.named_steps["model"].feature_importances_
for feat, imp in sorted(zip(FEATURE_COLUMNS, importances), key=lambda x: -x[1]):
    bar = "█" * int(imp * 40)
    print(f"  {feat:<20} {bar} {imp:.4f}")

# ─────────────────────────────────────────────
# Train SVM
# ─────────────────────────────────────────────
print("\n[2/2] Training SVM Pipeline...")
svm_pipeline.fit(X_train, y_train)
svm_pred = svm_pipeline.predict(X_test)
svm_prob = svm_pipeline.predict_proba(X_test)[:, 1]
svm_acc  = accuracy_score(y_test, svm_pred)
svm_auc  = roc_auc_score(y_test, svm_prob)
svm_cv   = cross_val_score(svm_pipeline, X, y, cv=5, scoring='accuracy').mean()

print(f"\n  SVM Results:")
print(f"  Accuracy      : {svm_acc:.4f}")
print(f"  ROC-AUC       : {svm_auc:.4f}")
print(f"  5-Fold CV Acc : {svm_cv:.4f}")
print(f"\n  Classification Report:")
print(classification_report(y_test, svm_pred, target_names=["Normal", "Intrusion"]))
cm2 = confusion_matrix(y_test, svm_pred)
print(f"  Confusion Matrix: TN={cm2[0][0]}  FP={cm2[0][1]}  FN={cm2[1][0]}  TP={cm2[1][1]}")

# ─────────────────────────────────────────────
# Select & Save Best
# ─────────────────────────────────────────────
print("\n" + "=" * 55)
print("  Model Comparison")
print("=" * 55)
print(f"  Random Forest  — Acc: {rf_acc:.4f}  AUC: {rf_auc:.4f}")
print(f"  SVM            — Acc: {svm_acc:.4f}  AUC: {svm_auc:.4f}")

best_pipeline = rf_pipeline if rf_auc >= svm_auc else svm_pipeline
best_name     = "Random Forest" if rf_auc >= svm_auc else "SVM"
model_type    = "rf" if rf_auc >= svm_auc else "svm"

joblib.dump(best_pipeline, "model.pkl")
joblib.dump(rf_pipeline,   "model_rf.pkl")
joblib.dump(svm_pipeline,  "model_svm.pkl")

# Scaler saved separately for backward compat, but log_parser no longer needs it
joblib.dump(best_pipeline.named_steps["scaler"], "scaler.pkl")

with open("model_type.txt", "w") as f:
    f.write(model_type)

print(f"\n  ✔ {best_name} Pipeline selected (model.pkl)")
print(f"  Saved: model.pkl, model_rf.pkl, model_svm.pkl, scaler.pkl")

# ─────────────────────────────────────────────
# Sanity check: idle system should NOT trigger
# ─────────────────────────────────────────────
print("\n" + "=" * 55)
print("  Sanity Check — Idle System State")
print("=" * 55)
scenarios = [
    ([0,  0,  0, 0, 0, 0, 0, 0], "All zeros"),
    ([10, 5,  0, 0, 0, 0, 0, 0], "Light activity"),
    ([52, 20, 0, 0, 0, 0, 1, 1], "Idle system (your case)"),
    ([100,50, 20,5, 2, 0, 1, 1], "Suspicious"),
    ([200,100,50,10,5, 3, 1, 1], "Clear intrusion"),
]
print(f"  {'Scenario':<26} {'Prediction':>10}  {'Intrusion%':>10}")
print(f"  {'-'*50}")
for vals, name in scenarios:
    d = pd.DataFrame([vals], columns=FEATURE_COLUMNS)
    pred  = best_pipeline.predict(d)[0]
    prob  = best_pipeline.predict_proba(d)[0][1] * 100
    label = "⚠ ALERT" if pred == 1 else "✔ OK"
    print(f"  {name:<26} {label:>10}  {prob:>9.1f}%")

print("=" * 55)
print("\n  Training complete. Run monitor.py to start detection.")
