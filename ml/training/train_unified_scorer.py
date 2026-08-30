"""
Train Unified XGBoost IOC Scorer
==================================
Loads ml/datasets/real/combined_dataset.npz, trains an XGBRegressor,
creates a SHAP TreeExplainer, and saves everything to
ml/saved/unified_ioc_scorer.joblib.

Run from project root:
  python ml/training/train_unified_scorer.py
"""
from __future__ import annotations

import os
import sys

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from datetime import datetime, timezone

import joblib
import numpy as np
import shap
from sklearn.metrics import mean_absolute_error, r2_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from xgboost import XGBRegressor

DATA_PATH  = os.path.join(_PROJECT_ROOT, "ml", "datasets", "real", "combined_dataset.npz")
MODEL_PATH = os.path.join(_PROJECT_ROOT, "ml", "saved", "unified_ioc_scorer.joblib")


def main() -> None:
    print("=" * 60)
    print("  Training Unified XGBoost IOC Scorer")
    print("=" * 60)

    if not os.path.exists(DATA_PATH):
        print(f"  ERROR: {DATA_PATH} not found.")
        print("  Run ml/training/build_dataset.py first.")
        sys.exit(1)

    data = np.load(DATA_PATH, allow_pickle=True)
    X = data["X"].astype(float)
    y = data["y"].astype(float)
    feature_names = list(data["feature_names"])

    print(f"  Dataset: {X.shape[0]} samples × {X.shape[1]} features")
    print(f"  Labels:  min={y.min():.1f}  max={y.max():.1f}  mean={y.mean():.1f}")

    # Replace any NaN/inf that crept in
    X = np.nan_to_num(X, nan=0.0, posinf=100.0, neginf=0.0)
    y = np.clip(y, 0, 100)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.15, random_state=42
    )

    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_test_s  = scaler.transform(X_test)

    # Sample weights: boost critical threat categories so the model
    # doesn't underpredict known-bad IPs from high-signal feeds.
    #   Feodo C2s       (y >= 90)  → weight 4.0
    #   Tor exits       (y >= 80)  → weight 2.5
    #   High abuse IPs  (y >= 65)  → weight 3.0
    #   Benign / noise  (y <= 10)  → weight 0.5
    #   Everything else            → weight 1.0
    sample_weights = np.where(
        y_train >= 90, 4.0,
        np.where(y_train >= 80, 2.5,
        np.where(y_train >= 65, 3.0,
        np.where(y_train <= 10, 0.5, 1.0)))
    )
    print(f"  Sample weights: min={sample_weights.min():.1f}  max={sample_weights.max():.1f}  "
          f"mean={sample_weights.mean():.2f}")

    # XGBoost
    model = XGBRegressor(
        n_estimators     = 300,
        max_depth        = 6,
        learning_rate    = 0.05,
        subsample        = 0.8,
        colsample_bytree = 0.8,
        reg_alpha        = 0.1,
        reg_lambda       = 1.0,
        random_state     = 42,
        n_jobs           = -1,
        verbosity        = 0,
    )
    print("\n  Training XGBoost (300 trees, sample weights)...")
    model.fit(X_train_s, y_train, sample_weight=sample_weights)

    # Evaluate
    preds = model.predict(X_test_s)
    preds = np.clip(preds, 0, 100)
    mae = mean_absolute_error(y_test, preds)
    r2  = r2_score(y_test, preds)
    print(f"  Overall MAE: {mae:.3f}")
    print(f"  Overall R²:  {r2:.4f}")

    # Evaluate per IOC type
    names = feature_names
    for ioc_type, idx in [("IP", 0), ("URL", 1), ("Hash", 2)]:
        mask = X_test[:, idx] == 1.0
        if mask.sum() > 0:
            m = mean_absolute_error(y_test[mask], preds[mask])
            print(f"  {ioc_type} MAE: {m:.3f}  (n={mask.sum()})")

    # SHAP explainer
    print("\n  Building SHAP TreeExplainer...")
    explainer = shap.TreeExplainer(model)

    # Feature importance
    importances = dict(sorted(
        zip(names, model.feature_importances_),
        key=lambda x: -x[1],
    ))
    print("\n  Top 10 feature importances:")
    for k, v in list(importances.items())[:10]:
        print(f"    {k:<38} {v:.4f}")

    # Save
    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    joblib.dump({
        "model":         model,
        "scaler":        scaler,
        "explainer":     explainer,
        "feature_names": names,
        "trained_at":    datetime.now(timezone.utc).isoformat(),
        "dataset_size":  len(X),
        "mae":           round(mae, 3),
        "r2":            round(r2, 4),
    }, MODEL_PATH)
    print(f"\n  Saved to {MODEL_PATH}")
    print("  Done.")


if __name__ == "__main__":
    main()
