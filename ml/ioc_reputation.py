"""
Model 2 — IOC Reputation Scorer
================================
Random Forest Regressor that outputs a 0-100 danger score for an IP
using aggregated threat-feed signals (no packet data).
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import RandomForestRegressor
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import MinMaxScaler

logger = logging.getLogger(__name__)

MODEL_PATH = "ml/saved/ioc_reputation_model.joblib"

# ---------------------------------------------------------------------------
# Country threat index — pre-built, banking sector weighted
# Higher value = historically more threat traffic toward financial sector
# ---------------------------------------------------------------------------

COUNTRY_THREAT_INDEX: dict[str, float] = {
    "CN": 0.85, "RU": 0.90, "KP": 0.95, "IR": 0.88, "NG": 0.75,
    "BR": 0.60, "UA": 0.65, "RO": 0.62, "TR": 0.58, "VN": 0.55,
    "US": 0.30, "DE": 0.25, "GB": 0.20, "FR": 0.22, "NL": 0.28,
    "TOR": 1.00,  # special: Tor exit node country placeholder
}
DEFAULT_COUNTRY_THREAT = 0.40


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class IOCFeatures:
    """All features extracted from threat-feed APIs for a single IP."""
    abuseipdb_confidence: float = 0.0        # 0-100
    abuseipdb_report_count: int = 0
    abuseipdb_days_since_last_report: float = 365.0
    otx_pulse_count: int = 0
    otx_malware_families: int = 0
    greynoise_classification: int = 0        # 0=benign, 1=suspicious, 2=malicious
    greynoise_riot: int = 0                  # 1 = known benign (e.g. Google)
    virustotal_malicious_count: int = 0
    virustotal_suspicious_count: int = 0
    is_tor_exit_node: int = 0
    is_known_vpn: int = 0
    is_datacenter_ip: int = 0
    asn_abuse_rate: float = 0.0             # 0.0-1.0
    country_threat_index: float = DEFAULT_COUNTRY_THREAT
    days_since_first_seen: float = 0.0

    def to_array(self) -> np.ndarray:
        return np.array([
            self.abuseipdb_confidence,
            self.abuseipdb_report_count,
            self.abuseipdb_days_since_last_report,
            self.otx_pulse_count,
            self.otx_malware_families,
            self.greynoise_classification,
            self.greynoise_riot,
            self.virustotal_malicious_count,
            self.virustotal_suspicious_count,
            self.is_tor_exit_node,
            self.is_known_vpn,
            self.is_datacenter_ip,
            self.asn_abuse_rate,
            self.country_threat_index,
            self.days_since_first_seen,
        ], dtype=float)

    @classmethod
    def feature_names(cls) -> list[str]:
        return [
            "abuseipdb_confidence",
            "abuseipdb_report_count",
            "abuseipdb_days_since_last_report",
            "otx_pulse_count",
            "otx_malware_families",
            "greynoise_classification",
            "greynoise_riot",
            "virustotal_malicious_count",
            "virustotal_suspicious_count",
            "is_tor_exit_node",
            "is_known_vpn",
            "is_datacenter_ip",
            "asn_abuse_rate",
            "country_threat_index",
            "days_since_first_seen",
        ]


@dataclass
class ReputationResult:
    ip: str
    reputation_score: float          # 0-100
    severity: str                    # CRITICAL / HIGH / MEDIUM / LOW / CLEAN
    confidence: float                # 0.0-1.0 (std dev of tree predictions)
    top_signals: list[str] = field(default_factory=list)
    recommended_action: str = ""

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "reputation_score": round(self.reputation_score, 2),
            "severity": self.severity,
            "confidence": round(self.confidence, 3),
            "top_signals": self.top_signals,
            "recommended_action": self.recommended_action,
        }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _severity_from_score(score: float) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    if score >= 20:
        return "LOW"
    return "CLEAN"


def _top_signals(features: IOCFeatures, score: float) -> list[str]:
    """Return a human-readable list of the dominant signals driving the score."""
    signals: list[tuple[float, str]] = []
    if features.is_tor_exit_node:
        signals.append((30.0, "tor_exit_node"))
    if features.abuseipdb_confidence >= 80:
        signals.append((features.abuseipdb_confidence, "high_abuseipdb_confidence"))
    if features.greynoise_classification == 2:
        signals.append((25.0, "greynoise_malicious"))
    if features.greynoise_riot:
        signals.append((-20.0, "known_benign_service"))
    if features.virustotal_malicious_count >= 5:
        signals.append((features.virustotal_malicious_count * 2.0, "virustotal_malicious"))
    if features.otx_pulse_count >= 3:
        signals.append((features.otx_pulse_count * 3.0, "high_otx_pulse_count"))
    if features.otx_malware_families >= 2:
        signals.append((features.otx_malware_families * 5.0, "malware_c2"))
    if features.is_known_vpn:
        signals.append((10.0, "known_vpn_exit"))
    if features.asn_abuse_rate >= 0.7:
        signals.append((features.asn_abuse_rate * 15.0, "high_asn_abuse_rate"))
    if features.country_threat_index >= 0.85:
        signals.append((features.country_threat_index * 10.0, "high_risk_country"))

    signals.sort(key=lambda x: -x[0])
    return [s[1] for s in signals[:5]]


def _recommended_action(result: "ReputationResult", features: IOCFeatures) -> str:
    if result.severity == "CRITICAL":
        reasons = ", ".join(result.top_signals[:3]) or "multiple threat signals"
        return f"Block immediately — {reasons} (score {result.reputation_score:.0f}/100)"
    if result.severity == "HIGH":
        return f"Investigate and consider blocking — score {result.reputation_score:.0f}/100"
    if result.severity == "MEDIUM":
        return f"Monitor closely — score {result.reputation_score:.0f}/100"
    if features.greynoise_riot:
        return "Known benign service — whitelist to reduce noise"
    return "No action required — low threat score"


# ---------------------------------------------------------------------------
# Synthetic training data generator (used when no labeled dataset available)
# ---------------------------------------------------------------------------

def _generate_synthetic_training_data(n_samples: int = 5000) -> tuple[np.ndarray, np.ndarray]:
    """
    Generate synthetic labeled IOC data for initial model training.
    In production, replace with AbuseIPDB bulk download + OTX enrichment.
    The formula mirrors the heuristic scoring used in the prompt.
    """
    rng = np.random.default_rng(42)
    rows: list[np.ndarray] = []
    labels: list[float] = []

    for _ in range(n_samples):
        is_tor = rng.integers(0, 2)
        greynoise_cls = rng.choice([0, 1, 2], p=[0.6, 0.2, 0.2])
        riot = 1 if greynoise_cls == 0 and rng.random() < 0.3 else 0
        abuse_conf = float(rng.integers(0, 101))
        abuse_reports = int(rng.exponential(5))
        days_last = float(rng.integers(0, 366))
        otx_pulses = int(rng.exponential(2))
        otx_families = int(rng.exponential(1))
        vt_malicious = int(rng.exponential(3))
        vt_suspicious = int(rng.exponential(2))
        is_vpn = rng.integers(0, 2)
        is_dc = rng.integers(0, 2)
        asn_rate = float(rng.uniform(0, 1))
        country_ti = float(rng.choice(list(COUNTRY_THREAT_INDEX.values())))
        days_first = float(rng.integers(0, 1460))

        feat = IOCFeatures(
            abuseipdb_confidence=abuse_conf,
            abuseipdb_report_count=abuse_reports,
            abuseipdb_days_since_last_report=days_last,
            otx_pulse_count=otx_pulses,
            otx_malware_families=otx_families,
            greynoise_classification=greynoise_cls,
            greynoise_riot=riot,
            virustotal_malicious_count=vt_malicious,
            virustotal_suspicious_count=vt_suspicious,
            is_tor_exit_node=int(is_tor),
            is_known_vpn=int(is_vpn),
            is_datacenter_ip=int(is_dc),
            asn_abuse_rate=asn_rate,
            country_threat_index=country_ti,
            days_since_first_seen=days_first,
        )

        # Weak label using heuristic formula
        score = (
            abuse_conf * 0.30
            + min(abuse_reports, 50) * 0.5
            + greynoise_cls * 15
            + otx_pulses * 4
            + otx_families * 5
            + vt_malicious * 3
            + is_tor * 30
            + is_vpn * 10
            + asn_rate * 15
            + country_ti * 10
        )
        score = max(0.0, min(100.0, score))
        if riot:
            score = max(0.0, score - 25.0)  # known-benign penalty

        rows.append(feat.to_array())
        labels.append(score)

    return np.array(rows), np.array(labels)


# ---------------------------------------------------------------------------
# Core class
# ---------------------------------------------------------------------------

class IOCReputationScorer:
    """
    Random Forest Regressor scoring IPs 0-100 from threat-feed signals.

    Usage:
        scorer = IOCReputationScorer()
        scorer.train()           # builds model from synthetic / real data
        result = scorer.score("185.220.101.47", features)
    """

    def __init__(self, n_estimators: int = 200, random_state: int = 42) -> None:
        self._model = RandomForestRegressor(
            n_estimators=n_estimators,
            max_depth=12,
            min_samples_leaf=5,
            random_state=random_state,
            n_jobs=-1,
        )
        self._scaler = MinMaxScaler()
        self._fitted = False

    # ------------------------------------------------------------------
    # Training
    # ------------------------------------------------------------------

    def train(
        self,
        X: np.ndarray | None = None,
        y: np.ndarray | None = None,
    ) -> dict[str, Any]:
        """
        Train on provided data or fall back to synthetic data.
        X: (n_samples, 15) feature matrix
        y: (n_samples,) score labels 0-100
        """
        if X is None or y is None:
            logger.info("No training data provided — generating synthetic dataset")
            X, y = _generate_synthetic_training_data(5000)

        X_train, X_val, y_train, y_val = train_test_split(X, y, test_size=0.15, random_state=42)
        X_train_s = self._scaler.fit_transform(X_train)
        X_val_s = self._scaler.transform(X_val)

        self._model.fit(X_train_s, y_train)
        self._fitted = True

        from sklearn.metrics import mean_absolute_error, r2_score
        preds = self._model.predict(X_val_s)
        mae = mean_absolute_error(y_val, preds)
        r2 = r2_score(y_val, preds)
        logger.info("IOC Reputation model trained — MAE=%.2f R²=%.3f", mae, r2)

        return {"mae": round(mae, 3), "r2": round(r2, 3), "n_train": len(X_train)}

    # ------------------------------------------------------------------
    # Scoring
    # ------------------------------------------------------------------

    def score(self, ip: str, features: IOCFeatures) -> ReputationResult:
        """Score a single IP."""
        if not self._fitted:
            raise RuntimeError("Model not trained — call train() first.")

        X = features.to_array().reshape(1, -1)
        X_s = self._scaler.transform(X)

        # Use all tree predictions to derive confidence
        tree_preds = np.array([tree.predict(X_s) for tree in self._model.estimators_])
        mean_score = float(np.mean(tree_preds))
        std_score = float(np.std(tree_preds))
        confidence = float(max(0.0, min(1.0, 1.0 - std_score / 50.0)))

        mean_score = max(0.0, min(100.0, mean_score))
        severity = _severity_from_score(mean_score)

        result = ReputationResult(
            ip=ip,
            reputation_score=mean_score,
            severity=severity,
            confidence=confidence,
            top_signals=_top_signals(features, mean_score),
        )
        result.recommended_action = _recommended_action(result, features)
        return result

    def score_batch(self, records: list[tuple[str, IOCFeatures]]) -> list[ReputationResult]:
        return [self.score(ip, feat) for ip, feat in records]

    # ------------------------------------------------------------------
    # Feature importance
    # ------------------------------------------------------------------

    def feature_importances(self) -> dict[str, float]:
        if not self._fitted:
            raise RuntimeError("Model not trained.")
        names = IOCFeatures.feature_names()
        importances = self._model.feature_importances_
        return dict(sorted(zip(names, importances), key=lambda x: -x[1]))

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def save(self, path: str = MODEL_PATH) -> None:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        joblib.dump(self, path)
        logger.info("IOCReputationScorer saved to %s", path)

    @classmethod
    def load(cls, path: str = MODEL_PATH) -> "IOCReputationScorer":
        obj = joblib.load(path)
        logger.info("IOCReputationScorer loaded from %s", path)
        return obj
