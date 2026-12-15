from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import math
from typing import Any
import uuid

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sqlalchemy.orm import Session
from xgboost import XGBClassifier

from app.detection.alerts import SEVERITY_RANK, SecurityAlert, create_security_alert
from app.events.models import SecurityEvent
from app.events.normalization import NormalizedSecurityEvent

FEATURE_NAMES: tuple[str, ...] = (
    "severity_rank",
    "log_bytes_out",
    "log_bytes_in",
    "failed_auth_indicator",
    "high_risk_port",
    "priv_or_proc_indicator",
    "off_hours_indicator",
    "out_of_order_indicator",
)

HIGH_RISK_PORTS = frozenset({4444, 1337, 31337, 6667, 5555, 9001, 2222})


@dataclass(frozen=True)
class MLAnomalyResult:
    """Explainable ML anomaly detection output from Scikit-learn + XGBoost."""

    is_anomaly: bool
    combined_score: float
    isolation_forest_score: float
    xgboost_probability: float
    severity: str
    feature_contributions: list[dict[str, Any]]
    summary: str


def _extract_feature_vector(normalized: NormalizedSecurityEvent) -> np.ndarray:
    attrs = normalized.attributes or {}
    sev_rank = float(SEVERITY_RANK.get(normalized.severity.lower(), 3))

    try:
        bytes_out = max(0.0, float(attrs.get("bytes_out") or 0.0))
    except (TypeError, ValueError):
        bytes_out = 0.0
    try:
        bytes_in = max(0.0, float(attrs.get("bytes_in") or 0.0))
    except (TypeError, ValueError):
        bytes_in = 0.0

    ev_type = normalized.event_type.lower()
    failed_auth = 1.0 if (
        "fail" in ev_type
        or "brute" in ev_type
        or (normalized.outcome or "").lower() in {"failure", "failed", "denied"}
    ) else 0.0

    dest_port = attrs.get("destination_port") or attrs.get("dest_port")
    try:
        high_risk_port = 1.0 if dest_port is not None and int(dest_port) in HIGH_RISK_PORTS else 0.0
    except (TypeError, ValueError):
        high_risk_port = 0.0

    priv_or_proc = 1.0 if any(
        kw in ev_type
        for kw in ("priv", "sudo", "suspicious", "malware", "ransomware", "exfil", "c2", "port_scan")
    ) or bool(attrs.get("impossible_travel") or attrs.get("tor_exit_node")) else 0.0

    hour = normalized.timestamp.hour
    off_hours = 1.0 if (hour < 6 or hour >= 22 or bool(attrs.get("off_hours_login"))) else 0.0
    out_of_order = 1.0 if normalized.out_of_order else 0.0

    return np.array(
        [
            sev_rank,
            math.log1p(bytes_out),
            math.log1p(bytes_in),
            failed_auth,
            high_risk_port,
            priv_or_proc,
            off_hours,
            out_of_order,
        ],
        dtype=np.float64,
    )


class _HybridAnomalyModels:
    """Holds fitted Scikit-learn IsolationForest, StandardScaler, and XGBoost classifier."""

    def __init__(self) -> None:
        rng = np.random.default_rng(42)

        # Normal baseline telemetry (n=240)
        normal = np.column_stack(
            [
                rng.choice([1.0, 2.0, 3.0], size=240, p=[0.4, 0.4, 0.2]),
                rng.normal(loc=6.0, scale=1.5, size=240).clip(0.0, 12.0),
                rng.normal(loc=6.5, scale=1.5, size=240).clip(0.0, 12.0),
                rng.binomial(1, 0.04, size=240).astype(np.float64),
                np.zeros(240, dtype=np.float64),
                np.zeros(240, dtype=np.float64),
                rng.binomial(1, 0.08, size=240).astype(np.float64),
                rng.binomial(1, 0.05, size=240).astype(np.float64),
            ]
        )

        # Anomalous telemetry (n=120)
        anomalous = np.column_stack(
            [
                rng.choice([3.0, 4.0, 5.0], size=120, p=[0.2, 0.5, 0.3]),
                rng.normal(loc=15.5, scale=2.5, size=120).clip(10.0, 22.0),
                rng.normal(loc=10.0, scale=2.5, size=120).clip(4.0, 18.0),
                rng.binomial(1, 0.6, size=120).astype(np.float64),
                rng.binomial(1, 0.55, size=120).astype(np.float64),
                rng.binomial(1, 0.75, size=120).astype(np.float64),
                rng.binomial(1, 0.55, size=120).astype(np.float64),
                rng.binomial(1, 0.3, size=120).astype(np.float64),
            ]
        )

        self.scaler = StandardScaler()
        x_all = np.vstack([normal, anomalous])
        y_all = np.concatenate([np.zeros(len(normal), dtype=np.int32), np.ones(len(anomalous), dtype=np.int32)])

        x_normal_scaled = self.scaler.fit_transform(normal)
        x_all_scaled = self.scaler.transform(x_all)

        self.isolation_forest = IsolationForest(
            n_estimators=100,
            contamination=0.05,
            random_state=42,
        )
        self.isolation_forest.fit(x_normal_scaled)

        self.xgb = XGBClassifier(
            n_estimators=60,
            max_depth=3,
            learning_rate=0.1,
            eval_metric="logloss",
            random_state=42,
            n_jobs=1,
        )
        self.xgb.fit(x_all_scaled, y_all)

        self.baseline_mean = normal.mean(axis=0)
        self.baseline_std = np.maximum(normal.std(axis=0), 0.25)
        self.feature_importances = self.xgb.feature_importances_


@lru_cache(maxsize=1)
def get_hybrid_ml_models() -> _HybridAnomalyModels:
    """Return cached Scikit-learn + XGBoost anomaly detection models."""
    return _HybridAnomalyModels()


def score_event_anomaly(normalized: NormalizedSecurityEvent) -> MLAnomalyResult:
    """Score a normalized security event using IsolationForest and XGBoost."""
    models = get_hybrid_ml_models()
    features = _extract_feature_vector(normalized)
    scaled = models.scaler.transform(features.reshape(1, -1))

    # IsolationForest decision_function: negative values are more anomalous
    raw_if_decision = float(models.isolation_forest.decision_function(scaled)[0])
    if_score = 1.0 / (1.0 + math.exp(5.0 * raw_if_decision))

    xgb_prob = float(models.xgb.predict_proba(scaled)[0][1])
    combined = round(min(1.0, max(0.0, 0.45 * if_score + 0.55 * xgb_prob)), 4)

    contributions: list[dict[str, Any]] = []
    for idx, name in enumerate(FEATURE_NAMES):
        z_dev = max(0.0, float((features[idx] - models.baseline_mean[idx]) / models.baseline_std[idx]))
        weight = float(models.feature_importances[idx])
        contrib_score = round(z_dev * (0.5 + weight), 4)
        if features[idx] > 0 or z_dev > 0.5:
            contributions.append(
                {
                    "feature": name,
                    "value": round(float(features[idx]), 4),
                    "baseline_mean": round(float(models.baseline_mean[idx]), 4),
                    "contribution": contrib_score,
                }
            )
    contributions.sort(key=lambda item: item["contribution"], reverse=True)

    is_anomaly = combined >= 0.65
    if combined >= 0.9:
        severity = "critical"
    elif combined >= 0.78:
        severity = "high"
    elif combined >= 0.65:
        severity = "medium"
    else:
        severity = "low"

    top_factors = ", ".join(c["feature"] for c in contributions[:3]) or "baseline_deviation"
    summary = (
        f"ML anomaly detector (Scikit-learn IsolationForest={if_score:.2f}, XGBoost={xgb_prob:.2f}) "
        f"scored event '{normalized.event_type}' at {combined:.2f} driven by {top_factors}."
    )
    return MLAnomalyResult(
        is_anomaly=is_anomaly,
        combined_score=combined,
        isolation_forest_score=round(if_score, 4),
        xgboost_probability=round(xgb_prob, 4),
        severity=severity,
        feature_contributions=contributions[:5],
        summary=summary,
    )


def evaluate_ml_anomaly_detection(
    db: Session,
    *,
    organization_id: uuid.UUID,
    event: SecurityEvent,
    normalized: NormalizedSecurityEvent,
) -> SecurityAlert | None:
    """Run ML anomaly scoring on an event and persist a SecurityAlert if anomalous."""
    result = score_event_anomaly(normalized)
    if not result.is_anomaly:
        return None

    explainability = {
        "summary": result.summary,
        "detection_method": "ml_anomaly",
        "technique": "ml_anomaly",
        "model_scores": {
            "isolation_forest_score": result.isolation_forest_score,
            "xgboost_probability": result.xgboost_probability,
            "combined_score": result.combined_score,
        },
        "feature_contributions": result.feature_contributions,
        "recommended_actions": [
            "Review the top contributing telemetry features and compare with asset baseline.",
            "Correlate with rule-based alerts for the same source IP, actor, or host.",
        ],
    }
    return create_security_alert(
        db,
        organization_id=organization_id,
        event_id=event.id,
        asset_id=event.asset_id,
        title=f"ML Anomaly Detected: {normalized.event_type}",
        description=result.summary,
        detection_source="ml_anomaly",
        technique="ml_anomaly",
        severity=result.severity,
        confidence_score=result.combined_score,
        explainability=explainability,
        source_ip=normalized.source_ip,
        destination_ip=normalized.destination_ip,
        actor=normalized.actor,
        event_severity=normalized.severity,
        detected_at=normalized.timestamp,
    )
