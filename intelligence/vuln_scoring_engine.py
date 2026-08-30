"""
intelligence/vuln_scoring_engine.py — ML Vulnerability Scoring Engine
======================================================================
Two-layer scoring:
  Layer 1: RandomForestRegressor (scikit-learn) — trained on CISA KEV + NVD data
  Layer 2: Deterministic rule-based fallback   — always available

Features (18):
  cvss_score, epss_score, is_cisa_kev, has_public_poc, asset_matched,
  asset_criticality, days_since_published, days_since_modified,
  trending_in_news, news_mention_count, misp_matched, banking_relevant,
  poc_count, cvss_attack_vector, cvss_attack_complexity,
  cvss_privileges_req, cvss_user_interaction, has_patch

Severity thresholds (vuln_score 0–100):
  >= 85 → CRITICAL
  >= 65 → HIGH
  >= 40 → MEDIUM
  <  40 → LOW
"""

from __future__ import annotations

import json
import logging
import os
import pickle
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import asyncpg
import numpy as np

logger = logging.getLogger(__name__)

MODELS_DIR = Path(os.getenv("MODELS_DIR", "models"))
MODEL_PATH  = MODELS_DIR / "vuln_rf_model.pkl"
SCALER_PATH = MODELS_DIR / "vuln_scaler.pkl"

# Severity thresholds
SEVERITY_CRITICAL = 85.0
SEVERITY_HIGH     = 65.0
SEVERITY_MEDIUM   = 40.0

# Cached model/scaler
_rf_model  = None
_scaler    = None
_using_ml  = False

# Banking-sector software keywords
BANKING_SOFTWARE_KEYWORDS = [
    "apache", "nginx", "openssl", "active directory", "exchange",
    "oracle", "swift", "temenos", "finastra", "murex", "flexcube",
    "t24", "misys", "fiserv", "jack henry", "finacle",
    "microsoft iis", "tomcat", "spring", "java", "jboss",
    "cisco", "fortinet", "palo alto", "checkpoint",
    "vmware", "citrix", "f5",
]

_CRITICALITY_INT = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
_VECTOR_INT      = {"NETWORK": 3, "ADJACENT": 2, "LOCAL": 1, "PHYSICAL": 0}
_COMPLEXITY_INT  = {"LOW": 2, "MEDIUM": 1, "HIGH": 0}
_PRIVS_INT       = {"NONE": 2, "LOW": 1, "HIGH": 0}
_INTERACTION_INT = {"NONE": 1, "REQUIRED": 0}

FEATURE_NAMES = [
    "cvss_score", "epss_score", "is_cisa_kev", "has_public_poc",
    "asset_matched", "asset_criticality", "days_since_published",
    "days_since_modified", "trending_in_news", "news_mention_count",
    "misp_matched", "banking_relevant", "poc_count",
    "cvss_attack_vector", "cvss_attack_complexity",
    "cvss_privileges_req", "cvss_user_interaction", "has_patch",
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_banking_relevant(cve_data: dict) -> bool:
    description = (cve_data.get("description") or "").lower()
    title       = (cve_data.get("title") or "").lower()
    cpe_list    = cve_data.get("cpe_list") or []
    products    = cve_data.get("affected_products") or []
    combined    = description + " " + title
    for c in cpe_list:
        combined += " " + str(c).lower()
    for p in products:
        combined += " " + str(p).lower()
    return any(kw in combined for kw in BANKING_SOFTWARE_KEYWORDS)


def _days_since(dt: datetime | str | None) -> int:
    if dt is None:
        return 999
    if isinstance(dt, str):
        try:
            dt = datetime.fromisoformat(dt.replace("Z", "+00:00"))
        except Exception:
            return 999
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return max((datetime.now(timezone.utc) - dt).days, 0)


def _match_assets(cve_data: dict, assets: list[dict]) -> tuple[list[str], str]:
    """
    Returns (matched_asset_ids, max_criticality_label).
    Matches via CPE, OS, service name, and keyword.
    """
    if not assets:
        return [], "NONE"

    cpe_list       = cve_data.get("cpe_list") or []
    description    = (cve_data.get("description") or "").lower()
    title          = (cve_data.get("title") or "").lower()
    combined_text  = description + " " + title

    matched: list[str] = []
    max_crit = 0

    for asset in assets:
        hostname   = (asset.get("hostname") or "").lower()
        os_name    = (asset.get("os") or "").lower()
        os_version = (asset.get("os_version") or "").lower()
        packages   = asset.get("packages") or []
        services   = asset.get("services") or asset.get("yaml_services") or []
        criticality_label = asset.get("criticality", "MEDIUM")

        if isinstance(packages, str):
            try:
                packages = json.loads(packages)
            except Exception:
                packages = []
        if isinstance(services, str):
            try:
                services = json.loads(services)
            except Exception:
                services = []

        asset_id = hostname or asset.get("ip", "unknown")
        hit      = False

        # 1. CPE → packages / OS
        for cpe in cpe_list:
            cpe_l  = str(cpe).lower()
            parts  = cpe_l.split(":")
            if len(parts) >= 5:
                vendor  = parts[3]
                product = parts[4]
                for pkg in packages:
                    pkg_name = (pkg.get("name") or "").lower()
                    if product and (product in pkg_name or pkg_name in product):
                        hit = True; break
                    if vendor and len(vendor) > 3 and vendor in pkg_name:
                        hit = True; break
                if hit:
                    break
                if (vendor in os_name or product in os_name or
                        vendor in os_version or product in os_version):
                    hit = True; break

        # 2. OS keyword
        if not hit:
            for cpe in cpe_list:
                cpe_l = str(cpe).lower()
                if "windows" in cpe_l and "windows" in os_name:
                    hit = True; break
                if ("linux" in cpe_l or "ubuntu" in cpe_l) and (
                        "linux" in os_name or "ubuntu" in os_name):
                    hit = True; break

        # 3. Service / port
        if not hit:
            for svc in services:
                svc_name = (svc.get("service") or svc.get("name") or "").lower()
                if svc_name and svc_name in combined_text:
                    hit = True; break

        # 4. Hostname keyword in CVE text
        if not hit and hostname and len(hostname) > 3 and hostname in combined_text:
            hit = True

        if hit and asset_id not in matched:
            matched.append(asset_id)
            crit_val = _CRITICALITY_INT.get(criticality_label.upper(), 2)
            if crit_val > max_crit:
                max_crit = crit_val

    crit_label = {4: "CRITICAL", 3: "HIGH", 2: "MEDIUM", 1: "LOW"}.get(max_crit, "NONE")
    return matched, crit_label


def _build_feature_vector(cve_data: dict, assets: list[dict]) -> tuple[np.ndarray, list[str], str]:
    """Build 18-dim feature vector. Returns (vector, matched_assets, max_crit)."""
    matched_assets, max_crit = _match_assets(cve_data, assets)

    cvss     = float(cve_data.get("cvss_v3_score") or cve_data.get("cvss_score") or 0)
    epss     = float(cve_data.get("epss_score") or 0)
    kev      = int(bool(cve_data.get("is_cisa_kev")))
    poc      = int(bool(cve_data.get("has_public_poc")))
    matched  = int(bool(matched_assets))
    crit_int = _CRITICALITY_INT.get(max_crit, 0)

    pub_date  = cve_data.get("published_date")
    mod_date  = cve_data.get("last_modified") or cve_data.get("modified_date")
    days_pub  = min(_days_since(pub_date), 3650)
    days_mod  = min(_days_since(mod_date), 3650)

    trending   = int(bool(cve_data.get("trending_in_news")))
    news_count = int(cve_data.get("news_mentions") or cve_data.get("news_mention_count") or 0)
    misp       = int(bool(cve_data.get("misp_matched")))
    banking    = int(_is_banking_relevant(cve_data))
    poc_count  = int(cve_data.get("poc_count") or 0)

    vector_str     = (cve_data.get("cvss_v3_vector") or cve_data.get("cvss_vector") or "")
    attack_vector  = _VECTOR_INT.get(cve_data.get("attack_vector", "NETWORK"), 3)
    attack_complex = _COMPLEXITY_INT.get(cve_data.get("attack_complexity", "LOW"), 2)
    privs_req      = _PRIVS_INT.get(cve_data.get("privileges_required", "NONE"), 2)
    user_int       = _INTERACTION_INT.get(cve_data.get("user_interaction", "NONE"), 1)

    # Parse from vector string if not provided
    if vector_str:
        vl = vector_str.upper()
        for av_key, av_val in [("AV:N", 3), ("AV:A", 2), ("AV:L", 1), ("AV:P", 0)]:
            if av_key in vl:
                attack_vector = av_val
                break
        for ac_key, ac_val in [("AC:L", 2), ("AC:M", 1), ("AC:H", 0)]:
            if ac_key in vl:
                attack_complex = ac_val
                break
        for pr_key, pr_val in [("PR:N", 2), ("PR:L", 1), ("PR:H", 0)]:
            if pr_key in vl:
                privs_req = pr_val
                break
        for ui_key, ui_val in [("UI:N", 1), ("UI:R", 0)]:
            if ui_key in vl:
                user_int = ui_val
                break

    has_patch = int(bool(cve_data.get("patch_available")))

    vec = np.array([
        cvss, epss, kev, poc, matched, crit_int,
        days_pub, days_mod, trending, news_count,
        misp, banking, poc_count,
        attack_vector, attack_complex, privs_req, user_int, has_patch,
    ], dtype=float)

    return vec, matched_assets, max_crit


# ---------------------------------------------------------------------------
# ML model load / save
# ---------------------------------------------------------------------------

def _load_model() -> bool:
    """Attempt to load saved RF model. Returns True on success."""
    global _rf_model, _scaler, _using_ml
    try:
        if MODEL_PATH.exists() and SCALER_PATH.exists():
            with open(MODEL_PATH, "rb") as f:
                _rf_model = pickle.load(f)
            with open(SCALER_PATH, "rb") as f:
                _scaler = pickle.load(f)
            _using_ml = True
            logger.info("Vuln RF model loaded from %s", MODEL_PATH)
            return True
    except Exception as exc:
        logger.warning("Could not load vuln RF model: %s", exc)
    _using_ml = False
    return False


def _ensure_model_loaded() -> bool:
    global _using_ml
    if _rf_model is not None:
        return True
    return _load_model()


def ml_status() -> dict:
    _ensure_model_loaded()
    meta_path = MODELS_DIR / "vuln_rf_meta.json"
    meta: dict = {}
    if meta_path.exists():
        try:
            meta = json.loads(meta_path.read_text())
        except Exception:
            pass
    return {
        "model_loaded": _using_ml,
        "last_trained": meta.get("trained_at"),
        "n_samples": meta.get("n_samples"),
        "feature_importances": meta.get("feature_importances"),
        "model_version": meta.get("model_version"),
        "using_fallback": not _using_ml,
        "top_features": _top_features(meta.get("feature_importances")),
    }


def _top_features(importances: dict | None) -> list[dict]:
    if not importances:
        return []
    return sorted(
        [{"name": k, "importance": v} for k, v in importances.items()],
        key=lambda x: x["importance"], reverse=True
    )[:5]


# ---------------------------------------------------------------------------
# Training (Part 2B)
# ---------------------------------------------------------------------------

def _generate_bootstrap_samples(existing_vulns: list[dict] | None = None) -> tuple:
    """
    Generate a synthetic training dataset from labeling rules.
    Augmented with any existing cti_vulnerabilities records if provided.
    """
    try:
        from sklearn.utils import shuffle as sk_shuffle
    except ImportError:
        return np.zeros((0, len(FEATURE_NAMES))), np.zeros(0)

    X_rows, y_rows = [], []

    def add(cvss, epss, kev, poc, matched, crit, days_pub, trending,
            misp, banking, poc_count, has_patch, label):
        vec = np.array([
            cvss, epss, kev, poc, matched, crit,
            days_pub, days_pub * 0.3, trending, max(0, trending * 2),
            misp, banking, poc_count,
            3, 2, 2, 1, has_patch,
        ], dtype=float)
        X_rows.append(vec)
        y_rows.append(label)

    # CISA KEV: label = 1.0
    for cvss in [9.8, 9.5, 8.8, 8.1, 7.5]:
        for matched, crit, bonus in [(1, 4, 0.15), (1, 3, 0.10), (0, 0, 0)]:
            label = min(1.0, 1.0 + (bonus if matched else 0))
            add(cvss, 0.7, 1, 1, matched, crit, 5, 1, 1, 1, 2, 0, label)
            add(cvss, 0.4, 1, 0, matched, crit, 30, 0, 0, 1, 0, 1, min(1.0, 0.9 + (bonus if matched else 0)))

    # CVSS 9.0+ + PoC (no KEV): label = 0.85
    for cvss in [9.8, 9.5, 9.1]:
        for matched, crit in [(1, 4), (1, 3), (0, 0)]:
            lbl = min(1.0, 0.85 + (0.15 if matched else 0))
            add(cvss, 0.5, 0, 1, matched, crit, 10, 1, 0, 1, 1, 0, lbl)

    # CVSS 9.0+ no PoC: label = 0.70
    for cvss in [9.8, 9.2, 9.0]:
        for matched in [1, 0]:
            lbl = min(1.0, 0.70 + (0.15 if matched else 0))
            add(cvss, 0.2, 0, 0, matched, 3 if matched else 0, 20, 0, 0, 1, 0, 1, lbl)

    # CVSS 7.0-8.9 + PoC: label = 0.65
    for cvss in [8.8, 8.1, 7.5, 7.2]:
        for matched, crit in [(1, 4), (1, 2), (0, 0)]:
            lbl = min(1.0, 0.65 + (0.15 if matched else 0))
            add(cvss, 0.3, 0, 1, matched, crit, 15, 1, 0, 1, 1, 0, lbl)

    # CVSS 7.0-8.9 no PoC: label = 0.45
    for cvss in [8.5, 7.8, 7.2]:
        for matched in [1, 0]:
            lbl = 0.45 + (0.15 if matched else 0)
            add(cvss, 0.1, 0, 0, matched, 2 if matched else 0, 45, 0, 0, 0, 0, 1, lbl)

    # CVSS < 7.0: label = 0.20
    for cvss in [6.5, 5.0, 4.0, 3.0]:
        add(cvss, 0.05, 0, 0, 0, 0, 90, 0, 0, 0, 0, 1, 0.20)
        add(cvss, 0.15, 0, 1, 0, 0, 30, 0, 0, 0, 0, 0, 0.30)

    # Augment with existing DB records
    if existing_vulns:
        for v in existing_vulns:
            vec, _, _ = _build_feature_vector(v, [])
            raw_score = float(v.get("vuln_score") or 0)
            label = raw_score / 100.0
            X_rows.append(vec)
            y_rows.append(label)

    X = np.array(X_rows, dtype=float)
    y = np.array(y_rows, dtype=float)
    return X, y


def train_vuln_model(existing_vulns: list[dict] | None = None) -> dict:
    """
    Train RandomForestRegressor and save to disk.
    Returns training metadata dict.
    """
    try:
        from sklearn.ensemble import RandomForestRegressor
        from sklearn.preprocessing import StandardScaler
        from sklearn.model_selection import cross_val_score
    except ImportError as exc:
        logger.error("scikit-learn not available: %s", exc)
        return {"error": str(exc)}

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    X, y = _generate_bootstrap_samples(existing_vulns)

    if len(X) < 10:
        logger.warning("Not enough training samples (%d) for RF model", len(X))
        return {"error": "insufficient_samples", "n_samples": len(X)}

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    rf = RandomForestRegressor(
        n_estimators=200,
        max_depth=8,
        min_samples_split=4,
        min_samples_leaf=2,
        random_state=42,
        n_jobs=-1,
    )
    rf.fit(X_scaled, y)

    # Quick cross-val for reporting
    cv_scores: list[float] = []
    try:
        cv_scores = cross_val_score(rf, X_scaled, y, cv=5, scoring="r2").tolist()
    except Exception:
        pass

    # Save
    with open(MODEL_PATH, "wb") as f:
        pickle.dump(rf, f)
    with open(SCALER_PATH, "wb") as f:
        pickle.dump(scaler, f)

    importances = {FEATURE_NAMES[i]: float(rf.feature_importances_[i])
                   for i in range(len(FEATURE_NAMES))}

    meta = {
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "n_samples": len(X),
        "model_version": f"rf-v{datetime.now().strftime('%Y%m%d')}",
        "feature_importances": importances,
        "metrics": {
            "cv_r2_mean": float(np.mean(cv_scores)) if cv_scores else None,
            "cv_r2_std": float(np.std(cv_scores)) if cv_scores else None,
        },
    }
    (MODELS_DIR / "vuln_rf_meta.json").write_text(json.dumps(meta, indent=2))

    # Update global cache
    global _rf_model, _scaler, _using_ml
    _rf_model  = rf
    _scaler    = scaler
    _using_ml  = True

    logger.info("Vuln RF model trained: %d samples, R²=%.3f",
                len(X), meta["metrics"].get("cv_r2_mean") or 0)
    return meta


# ---------------------------------------------------------------------------
# Core scoring function (Part 2C)
# ---------------------------------------------------------------------------

def score_vulnerability(cve_data: dict, assets: list[dict] | None = None) -> dict:
    """
    Score a CVE against our infrastructure.
    Tries ML model first; falls back to deterministic rules on failure.

    Returns:
        vuln_score          float  0-100
        vuln_severity       str    CRITICAL/HIGH/MEDIUM/LOW
        ml_score            float  0-1 (raw RF output) or None
        ml_confidence       float  0-1 or None
        affected_assets     list
        asset_criticality_max str
        banking_relevant    bool
        score_breakdown     dict
        score_explanation   str
        using_ml            bool
    """
    if assets is None:
        assets = []

    _ensure_model_loaded()

    vec, matched_assets, max_crit = _build_feature_vector(cve_data, assets)
    banking = bool(_is_banking_relevant(cve_data))

    ml_score:      float | None = None
    ml_confidence: float | None = None
    used_ml = False

    if _using_ml and _rf_model is not None and _scaler is not None:
        try:
            vec_scaled = _scaler.transform(vec.reshape(1, -1))
            ml_raw = float(np.clip(_rf_model.predict(vec_scaled)[0], 0, 1))
            # Per-tree variance as confidence proxy
            tree_preds = np.array([t.predict(vec_scaled)[0] for t in _rf_model.estimators_])
            confidence = float(1.0 - np.std(tree_preds))
            ml_score      = ml_raw
            ml_confidence = round(max(0.0, min(1.0, confidence)), 3)
            used_ml = True
        except Exception as exc:
            logger.warning("ML scoring failed, using fallback: %s", exc)

    if used_ml and ml_score is not None:
        raw_score = round(ml_score * 100, 1)
        breakdown = {f: float(vec[i]) for i, f in enumerate(FEATURE_NAMES)}
        explanation = _ml_explanation(cve_data, matched_assets, max_crit, ml_score)
    else:
        # Deterministic fallback (Part 2E)
        result_rb = _score_rules(cve_data, matched_assets, max_crit, banking, vec)
        raw_score  = result_rb["vuln_score"]
        breakdown  = result_rb["score_breakdown"]
        explanation = result_rb["score_explanation"]

    final_score = round(min(max(raw_score, 0.0), 100.0), 1)

    if final_score >= SEVERITY_CRITICAL:
        severity = "CRITICAL"
    elif final_score >= SEVERITY_HIGH:
        severity = "HIGH"
    elif final_score >= SEVERITY_MEDIUM:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return {
        "vuln_score":           final_score,
        "vuln_severity":        severity,
        "ml_score":             ml_score,
        "ml_confidence":        ml_confidence,
        "ml_features":          breakdown,
        "score_breakdown":      breakdown,
        "score_explanation":    explanation,
        "affected_assets":      matched_assets,
        "asset_criticality_max": max_crit,
        "banking_relevant":     banking,
        "using_ml":             used_ml,
    }


def _ml_explanation(cve_data: dict, matched: list[str], max_crit: str, ml_score: float) -> str:
    parts = [f"ML score {ml_score*100:.0f}/100"]
    if cve_data.get("is_cisa_kev"):
        parts.append("CISA KEV")
    if cve_data.get("has_public_poc"):
        parts.append("public PoC")
    if matched:
        parts.append(f"asset match ({', '.join(matched[:2])})")
    if cve_data.get("epss_score", 0) > 0.5:
        parts.append(f"EPSS {cve_data['epss_score']:.2f}")
    cvss = cve_data.get("cvss_v3_score") or cve_data.get("cvss_score") or 0
    return f"CVSS {cvss} | " + "; ".join(parts)


def _score_rules(cve_data: dict, matched_assets: list[str],
                 max_crit: str, banking: bool, vec: np.ndarray) -> dict:
    """Deterministic rule-based scoring (Part 2E fallback)."""
    cvss = float(cve_data.get("cvss_v3_score") or cve_data.get("cvss_score") or 0)
    base  = round((cvss / 10.0) * 100, 1)
    breakdown: dict[str, float] = {"base_cvss": base}
    bonuses = 0.0
    reasons = [f"CVSS {cvss:.1f} → {base:.0f}pts base"]

    if matched_assets:
        bonuses += 30
        breakdown["asset_matched"] = 30
        reasons.append(f"asset match ({', '.join(matched_assets[:2])}) +30")
    else:
        breakdown["asset_matched"] = 0

    if cve_data.get("is_cisa_kev"):
        bonuses += 25
        breakdown["cisa_kev"] = 25
        reasons.append("CISA KEV +25")
    else:
        breakdown["cisa_kev"] = 0

    if cve_data.get("has_public_poc"):
        bonuses += 20
        breakdown["has_public_poc"] = 20
        reasons.append("public PoC +20")
    else:
        breakdown["has_public_poc"] = 0

    epss = float(cve_data.get("epss_score") or 0)
    if epss > 0.5:
        bonuses += 15
        breakdown["epss_high"] = 15
        reasons.append(f"EPSS {epss:.2f} +15")
    else:
        breakdown["epss_high"] = 0

    if cve_data.get("trending_in_news"):
        bonuses += 10
        breakdown["trending_in_news"] = 10
        reasons.append("trending in news +10")
    else:
        breakdown["trending_in_news"] = 0

    if cve_data.get("misp_matched"):
        bonuses += 15
        breakdown["misp_matched"] = 15
        reasons.append("MISP CTI match +15")
    else:
        breakdown["misp_matched"] = 0

    if banking:
        bonuses += 10
        breakdown["banking_sector"] = 10
        reasons.append("banking software +10")
    else:
        breakdown["banking_sector"] = 0

    days_old = _days_since(cve_data.get("published_date"))
    if days_old < 7:
        bonuses += 5
        breakdown["days_fresh"] = 5
        reasons.append("< 7 days old +5")
    elif days_old > 90 and not cve_data.get("is_cisa_kev"):
        bonuses -= 5
        breakdown["days_old"] = -5
        reasons.append("> 90 days, not exploited -5")
    else:
        breakdown["days_fresh"] = 0

    if cve_data.get("patch_available"):
        bonuses -= 10
        breakdown["patch_available"] = -10
        reasons.append("patch available -10")
    else:
        breakdown["patch_available"] = 0

    final = round(min(base + bonuses, 100.0), 1)
    final = max(final, 0.0)
    return {
        "vuln_score":       final,
        "score_breakdown":  breakdown,
        "score_explanation": "; ".join(reasons),
    }


# ---------------------------------------------------------------------------
# DB helpers
# ---------------------------------------------------------------------------

async def rescore_all_vulnerabilities(db_pool: asyncpg.Pool) -> int:
    """Re-score all non-acknowledged vulnerabilities. Called every 30 min."""
    try:
        from intelligence.asset_inventory import get_all_assets
        assets = await get_all_assets(db_pool)
    except Exception:
        try:
            rows = await db_pool.fetch(
                "SELECT ip, hostname, os, os_version, services, packages FROM tip_assets"
            )
            assets = [dict(r) for r in rows]
        except Exception:
            assets = []

    try:
        vuln_rows = await db_pool.fetch(
            """
            SELECT id, cve_id, cvss_v3_score, epss_score, is_cisa_kev,
                   has_public_poc, trending_in_news, misp_matched,
                   patch_available, published_date, last_modified,
                   cpe_list, affected_products, description, title,
                   attack_vector, attack_complexity, privileges_required,
                   user_interaction, poc_count, news_mentions, cvss_v3_vector
            FROM cti_vulnerabilities
            WHERE status != 'acknowledged'
            """
        )
    except Exception as exc:
        logger.error("Failed to fetch vulnerabilities for rescoring: %s", exc)
        return 0

    rescored = 0
    for row in vuln_rows:
        cve_data = dict(row)
        for field in ("cpe_list", "affected_products"):
            v = cve_data.get(field)
            if isinstance(v, str):
                try:
                    cve_data[field] = json.loads(v)
                except Exception:
                    cve_data[field] = []

        result = score_vulnerability(cve_data, assets)

        try:
            await db_pool.execute(
                """
                UPDATE cti_vulnerabilities SET
                    vuln_score            = $1,
                    vuln_severity         = $2,
                    affected_assets       = $3::jsonb,
                    asset_criticality_max = $4,
                    banking_relevant      = $5,
                    ml_score              = $6,
                    ml_confidence         = $7,
                    ml_features           = $8::jsonb,
                    score_breakdown       = $9::jsonb,
                    score_explanation     = $10,
                    updated_at            = NOW()
                WHERE id = $11
                """,
                result["vuln_score"],
                result["vuln_severity"],
                json.dumps(result["affected_assets"]),
                result["asset_criticality_max"],
                result["banking_relevant"],
                result["ml_score"],
                result["ml_confidence"],
                json.dumps(result["ml_features"]),
                json.dumps(result["score_breakdown"]),
                result["score_explanation"],
                row["id"],
            )
            rescored += 1
        except Exception as exc:
            logger.debug("Failed to update score for %s: %s", row.get("cve_id"), exc)

    logger.info("Vuln scoring: rescored %d vulnerabilities", rescored)
    return rescored


async def retrain_vuln_model_from_db(db_pool: asyncpg.Pool) -> dict:
    """Pull all cti_vulnerabilities as ground truth and retrain."""
    try:
        rows = await db_pool.fetch(
            """
            SELECT cve_id, cvss_v3_score, epss_score, is_cisa_kev,
                   has_public_poc, trending_in_news, misp_matched,
                   patch_available, published_date, last_modified,
                   attack_vector, attack_complexity, privileges_required,
                   user_interaction, poc_count, news_mentions,
                   banking_relevant, vuln_score, cpe_list, affected_products,
                   description, title, cvss_v3_vector
            FROM cti_vulnerabilities
            LIMIT 50000
            """
        )
        vulns = []
        for r in rows:
            d = dict(r)
            for f in ("cpe_list", "affected_products"):
                if isinstance(d.get(f), str):
                    try:
                        d[f] = json.loads(d[f])
                    except Exception:
                        d[f] = []
            vulns.append(d)
    except Exception as exc:
        logger.warning("Could not load DB vulns for retraining: %s", exc)
        vulns = []

    meta = train_vuln_model(vulns if vulns else None)

    if db_pool and "error" not in meta:
        try:
            await db_pool.execute(
                """
                INSERT INTO cti_ml_training_runs
                  (trained_at, n_samples, feature_importances, model_version, metrics)
                VALUES ($1, $2, $3::jsonb, $4, $5::jsonb)
                """,
                datetime.fromisoformat(meta["trained_at"]).replace(tzinfo=None),
                meta["n_samples"],
                json.dumps(meta["feature_importances"]),
                meta["model_version"],
                json.dumps(meta["metrics"]),
            )
        except Exception as exc:
            logger.warning("Could not record training run: %s", exc)

    return meta


async def score_and_store_vulnerability(db_pool: asyncpg.Pool, cve_data: dict) -> dict:
    """Score a single CVE and upsert into cti_vulnerabilities."""
    try:
        from intelligence.asset_inventory import get_all_assets
        assets = await get_all_assets(db_pool)
    except Exception:
        try:
            rows = await db_pool.fetch(
                "SELECT ip, hostname, os, os_version, services, packages FROM tip_assets"
            )
            assets = [dict(r) for r in rows]
        except Exception:
            assets = []

    result = score_vulnerability(cve_data, assets)
    cve_data.update(result)
    return cve_data
