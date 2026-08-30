"""
Unified IOC Scorer — XGBoost + SHAP
=====================================
Loads ml/saved/unified_ioc_scorer.joblib and scores any IOC
(IP, URL, or hash) returning a 0-100 danger score plus SHAP
factor explanations.
"""
from __future__ import annotations

import logging

import numpy as np

from ml.unified_ioc_features import UnifiedIOCFeatures

logger = logging.getLogger(__name__)

MODEL_PATH = "ml/saved/unified_ioc_scorer.joblib"


class UnifiedIOCScorer:
    def __init__(self) -> None:
        self._data: dict | None = None

    def load(self, path: str = MODEL_PATH) -> None:
        import joblib
        self._data = joblib.load(path)
        logger.info(
            "UnifiedIOCScorer loaded — %d training samples  MAE=%.2f  R²=%.4f",
            self._data.get("dataset_size", 0),
            self._data.get("mae", 0),
            self._data.get("r2", 0),
        )

    @property
    def is_loaded(self) -> bool:
        return self._data is not None

    def score(
        self,
        ioc_value: str,
        features: UnifiedIOCFeatures,
        ioc_type: str = "ip",
    ) -> dict:
        if not self.is_loaded:
            raise RuntimeError("UnifiedIOCScorer not loaded — call load() first")

        model     = self._data["model"]
        scaler    = self._data["scaler"]
        explainer = self._data["explainer"]
        names     = self._data["feature_names"]

        X   = features.to_array().reshape(1, -1)
        X   = np.nan_to_num(X, nan=0.0, posinf=100.0, neginf=0.0)
        X_s = scaler.transform(X)

        raw   = float(model.predict(X_s)[0])
        score = float(np.clip(raw, 0.0, 100.0))

        # SHAP values
        shap_vals   = explainer.shap_values(X_s)[0]
        base_score  = float(explainer.expected_value)

        contributions = sorted(
            zip(names, shap_vals, X[0]),
            key=lambda x: abs(x[1]),
            reverse=True,
        )

        top_factors = [
            {
                "feature":   name,
                "impact":    round(float(sv), 2),
                "value":     round(float(rv), 3),
                "direction": "increases" if sv > 0 else "reduces",
            }
            for name, sv, rv in contributions[:6]
            if abs(sv) > 0.05
        ]

        positive = [
            f"{f['feature'].replace('_', ' ')} (+{f['impact']})"
            for f in top_factors if f["impact"] > 0
        ]
        narrative = (
            f"This {ioc_type} is flagged because: "
            + ", ".join(positive[:3])
            if positive
            else "No strong malicious signals detected"
        )

        if   score >= 80: severity = "CRITICAL"
        elif score >= 60: severity = "HIGH"
        elif score >= 40: severity = "MEDIUM"
        elif score >= 20: severity = "LOW"
        else:             severity = "CLEAN"

        return {
            "ioc":         ioc_value,
            "ioc_type":    ioc_type,
            "score":       round(score, 1),
            "severity":    severity,
            "top_factors": top_factors,
            "narrative":   narrative,
            "base_score":  round(base_score, 2),
        }

    @classmethod
    def load_singleton(cls, path: str = MODEL_PATH) -> "UnifiedIOCScorer":
        obj = cls()
        obj.load(path)
        return obj


# --------------------------------------------------------------------------
# Module-level lazy singleton
# --------------------------------------------------------------------------

_unified_scorer: UnifiedIOCScorer | None = None


def get_unified_scorer() -> UnifiedIOCScorer:
    global _unified_scorer
    if _unified_scorer is None:
        _unified_scorer = UnifiedIOCScorer.load_singleton()
    return _unified_scorer
