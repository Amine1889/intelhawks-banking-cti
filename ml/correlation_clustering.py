"""
Model 1 — Alert Correlation Clustering
=======================================
Groups Wazuh alerts into attack campaigns using DBSCAN.
No labels needed — purely unsupervised.
"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import joblib
import numpy as np
from sklearn.cluster import DBSCAN
from sklearn.preprocessing import StandardScaler

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MODEL_PATH = "ml/saved/alert_clusterer.joblib"

EVENT_TYPE_MAP: dict[str, int] = {
    "failed_login": 1,
    "port_scan": 2,
    "brute_force": 3,
    "malware_detected": 4,
    "file_integrity": 5,
    "privilege_escalation": 6,
    "lateral_movement": 7,
    "data_exfiltration": 8,
    "web_attack": 9,
    "unknown": 0,
}

MITRE_TACTIC_MAP: dict[str, int] = {
    "reconnaissance": 1,
    "resource-development": 2,
    "initial-access": 3,
    "execution": 4,
    "persistence": 5,
    "privilege-escalation": 6,
    "defense-evasion": 7,
    "credential-access": 8,
    "discovery": 9,
    "lateral-movement": 10,
    "collection": 11,
    "command-and-control": 12,
    "exfiltration": 13,
    "impact": 14,
    "unknown": 0,
}

COUNTRY_ENCODE: dict[str, int] = {}  # populated lazily via _encode_country


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class CampaignSummary:
    cluster_id: int
    alert_count: int
    src_ips: list[str]
    dst_ports: list[int]
    event_types: list[str]
    mitre_tactics: list[str]
    start_time: datetime | None
    end_time: datetime | None
    centroid: list[float] = field(default_factory=list)
    campaign_label: str = ""

    def to_dict(self) -> dict:
        return {
            "cluster_id": self.cluster_id,
            "alert_count": self.alert_count,
            "src_ips": self.src_ips,
            "dst_ports": self.dst_ports,
            "event_types": self.event_types,
            "mitre_tactics": self.mitre_tactics,
            "start_time": self.start_time.isoformat() if self.start_time else None,
            "end_time": self.end_time.isoformat() if self.end_time else None,
            "campaign_label": self.campaign_label,
        }


@dataclass
class TrainingResult:
    n_alerts_trained: int
    n_clusters: int
    n_noise_points: int
    eps_used: float
    min_samples_used: int
    trained_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    cluster_sizes: dict[int, int] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "n_alerts_trained": self.n_alerts_trained,
            "n_clusters": self.n_clusters,
            "n_noise_points": self.n_noise_points,
            "eps_used": self.eps_used,
            "min_samples_used": self.min_samples_used,
            "trained_at": self.trained_at.isoformat(),
            "cluster_sizes": self.cluster_sizes,
        }


# ---------------------------------------------------------------------------
# Feature extraction helpers
# ---------------------------------------------------------------------------

def _hash_asn(asn: str | None) -> float:
    """Stable 0-1 hash of an ASN string for use as a numeric feature."""
    if not asn:
        return 0.0
    return int(hashlib.md5(asn.encode()).hexdigest(), 16) % 10_000 / 10_000.0


def _encode_country(code: str | None) -> int:
    """Lazily assign integer codes to country ISO strings."""
    if not code:
        return 0
    if code not in COUNTRY_ENCODE:
        COUNTRY_ENCODE[code] = len(COUNTRY_ENCODE) + 1
    return COUNTRY_ENCODE[code]


def _encode_event_type(raw: str | None) -> int:
    if not raw:
        return 0
    raw_lower = raw.lower()
    for key, val in EVENT_TYPE_MAP.items():
        if key in raw_lower:
            return val
    return 0


def _encode_mitre_tactic(tactic: str | None) -> int:
    if not tactic:
        return 0
    return MITRE_TACTIC_MAP.get(tactic.lower().replace("_", "-"), 0)


def extract_features(alert: dict[str, Any]) -> np.ndarray:
    """
    Extract the 7-dimensional feature vector from a Wazuh alert dict.

    Expected keys (all optional with safe defaults):
        src_ip_asn, dst_port, event_type, timestamp (ISO8601),
        alert_frequency, country_code, mitre_tactic
    """
    asn_hash = _hash_asn(alert.get("src_ip_asn") or alert.get("asn"))
    dst_port = float(alert.get("dst_port") or 0)

    event_enc = _encode_event_type(
        alert.get("event_type") or alert.get("rule_group") or ""
    )

    ts_raw = alert.get("timestamp") or alert.get("@timestamp") or ""
    try:
        if isinstance(ts_raw, datetime):
            hour = ts_raw.hour
        elif isinstance(ts_raw, str) and ts_raw:
            dt = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
            hour = dt.hour
        else:
            hour = 0
    except (ValueError, AttributeError, TypeError):
        hour = 0

    freq = float(alert.get("alert_frequency") or 0)
    country_enc = _encode_country(
        alert.get("country_code") or alert.get("geoip", {}).get("country_iso_code")
    )
    tactic_enc = _encode_mitre_tactic(alert.get("mitre_tactic"))

    return np.array(
        [asn_hash, dst_port, event_enc, hour, freq, country_enc, tactic_enc],
        dtype=float,
    )


# ---------------------------------------------------------------------------
# Core class
# ---------------------------------------------------------------------------

class AlertClusterer:
    """
    DBSCAN-based alert clustering to group Wazuh alerts into campaigns.

    Usage:
        clusterer = AlertClusterer()
        clusterer.fit(alerts)
        cluster_id = clusterer.predict_cluster(new_alert)
        summary = clusterer.get_campaign_summary(cluster_id)
    """

    def __init__(self, eps: float = 0.5, min_samples: int = 5) -> None:
        self.eps = eps
        self.min_samples = min_samples
        self._scaler = StandardScaler()
        self._model: DBSCAN | None = None
        self._centroids: np.ndarray | None = None       # shape (n_clusters, n_features)
        self._cluster_ids: list[int] = []               # unique cluster labels (excl. -1)
        self._training_alerts: list[dict] = []          # kept for summary generation
        self._labels: np.ndarray | None = None

    # ------------------------------------------------------------------
    # Training
    # ------------------------------------------------------------------

    def fit(self, alerts: list[dict]) -> TrainingResult:
        """
        Train DBSCAN on the provided Wazuh alert list.
        Automatically relaxes parameters if fewer than 200 alerts.
        """
        n = len(alerts)
        eps = self.eps
        min_samples = self.min_samples

        if n < 200:
            logger.warning(
                "Only %d alerts available — using loose clustering (eps=0.5, min_samples=2)", n
            )
            eps = 0.5
            min_samples = 2

        X_raw = np.array([extract_features(a) for a in alerts])
        X = self._scaler.fit_transform(X_raw)

        self._model = DBSCAN(eps=eps, min_samples=min_samples, metric="euclidean", n_jobs=-1)
        self._labels = self._model.fit_predict(X)

        self._training_alerts = alerts
        self._cluster_ids = sorted(set(self._labels) - {-1})

        # compute centroids for real-time assignment
        if self._cluster_ids:
            self._centroids = np.array(
                [X[self._labels == cid].mean(axis=0) for cid in self._cluster_ids]
            )
        else:
            self._centroids = np.empty((0, X.shape[1]))

        cluster_sizes = {
            cid: int((self._labels == cid).sum()) for cid in self._cluster_ids
        }

        result = TrainingResult(
            n_alerts_trained=n,
            n_clusters=len(self._cluster_ids),
            n_noise_points=int((self._labels == -1).sum()),
            eps_used=eps,
            min_samples_used=min_samples,
            cluster_sizes=cluster_sizes,
        )
        logger.info(
            "Clustering complete: %d alerts → %d clusters, %d noise",
            n, result.n_clusters, result.n_noise_points,
        )
        return result

    def retrain(self) -> TrainingResult:
        """Re-fit on the same stored training alerts (called by daily scheduler)."""
        if not self._training_alerts:
            raise RuntimeError("No training data — call fit() first.")
        return self.fit(self._training_alerts)

    # ------------------------------------------------------------------
    # Inference
    # ------------------------------------------------------------------

    def predict_cluster(self, alert: dict) -> int:
        """
        Assign a single new alert to the nearest existing cluster.
        Returns -1 if no model is fitted or nearest centroid is too far.
        """
        if self._model is None or self._centroids is None or len(self._centroids) == 0:
            return -1

        feat_raw = extract_features(alert).reshape(1, -1)
        feat = self._scaler.transform(feat_raw)

        distances = np.linalg.norm(self._centroids - feat, axis=1)
        nearest_idx = int(np.argmin(distances))
        nearest_dist = float(distances[nearest_idx])

        # Use eps as the assignment threshold
        if nearest_dist > self.eps * 2:
            return -1  # too far from every cluster → noise

        return self._cluster_ids[nearest_idx]

    # ------------------------------------------------------------------
    # Campaign summaries
    # ------------------------------------------------------------------

    def get_campaign_summary(self, cluster_id: int) -> CampaignSummary:
        """Return a human-readable summary for the given cluster."""
        if self._labels is None:
            raise RuntimeError("Model not fitted.")

        if cluster_id == -1:
            # Noise bucket — summarise all noise alerts
            indices = [i for i, l in enumerate(self._labels) if l == -1]
        else:
            indices = [i for i, l in enumerate(self._labels) if l == cluster_id]

        if not indices:
            raise ValueError(f"Cluster {cluster_id} not found.")

        alerts = [self._training_alerts[i] for i in indices]

        src_ips = list({a.get("src_ip", "") for a in alerts if a.get("src_ip")})
        dst_ports = list({int(a["dst_port"]) for a in alerts if a.get("dst_port")})
        event_types = list({a.get("event_type", "unknown") for a in alerts})
        tactics = list({a.get("mitre_tactic", "unknown") for a in alerts})

        timestamps = []
        for a in alerts:
            ts_raw = a.get("timestamp") or a.get("@timestamp", "")
            try:
                if isinstance(ts_raw, datetime):
                    timestamps.append(ts_raw)
                elif isinstance(ts_raw, str) and ts_raw:
                    timestamps.append(datetime.fromisoformat(ts_raw.replace("Z", "+00:00")))
            except (ValueError, AttributeError, TypeError):
                pass

        start = min(timestamps) if timestamps else None
        end = max(timestamps) if timestamps else None

        # derive a human label from dominant event type + tactic
        dominant_event = max(set(event_types), key=event_types.count) if event_types else "unknown"
        dominant_tactic = max(set(tactics), key=tactics.count) if tactics else "unknown"
        label = f"{dominant_tactic.replace('-', ' ').title()} — {dominant_event.replace('_', ' ').title()}"

        return CampaignSummary(
            cluster_id=cluster_id,
            alert_count=len(alerts),
            src_ips=src_ips[:20],   # cap to avoid huge payloads
            dst_ports=dst_ports[:20],
            event_types=event_types,
            mitre_tactics=tactics,
            start_time=start,
            end_time=end,
            campaign_label=label,
        )

    def get_all_campaign_summaries(self) -> list[CampaignSummary]:
        return [self.get_campaign_summary(cid) for cid in self._cluster_ids]

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def save(self, path: str = MODEL_PATH) -> None:
        import os
        os.makedirs(os.path.dirname(path), exist_ok=True)
        joblib.dump(self, path)
        logger.info("AlertClusterer saved to %s", path)

    @classmethod
    def load(cls, path: str = MODEL_PATH) -> "AlertClusterer":
        obj = joblib.load(path)
        logger.info("AlertClusterer loaded from %s", path)
        return obj
