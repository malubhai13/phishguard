"""
app/model_service.py — Singleton Random Forest model & SHAP explainer loader.

Guarantees:
- Loads model/phishing_model.pkl once at startup (never per request).
- Verifies expected feature count (25) against app.features.FEATURE_NAMES.
- Uses real predict_proba() outputs — never fabricates predictions or confidence.
- Uses real SHAP TreeExplainer values when available — never fabricates SHAP values.
- Reports clear, non-sensitive error states if the artifact is missing or incompatible.
"""

from __future__ import annotations

import logging
import time
import warnings
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Tuple

import joblib
import numpy as np

from app.config import (
    RECOMMENDATION_INVALID,
    RECOMMENDATION_LEGITIMATE,
    RECOMMENDATION_NOT_FOUND,
    RECOMMENDATION_PHISHING,
)
from app.features import (
    FEATURE_METADATA,
    FEATURE_NAMES,
    REASON_MAP,
    extract_detailed,
)
from app.schemas import (
    FeatureDetail,
    LegacyReason,
    PredictionResponse,
    ShapContribution,
)
from app.validator import ValidationResult

logger = logging.getLogger("phishguard.model")


class ModelUnavailableError(RuntimeError):
    """Raised when the trained ML model cannot be loaded or used."""


class ModelService:
    def __init__(self, model_path: Path) -> None:
        self.model_path = Path(model_path)
        self.model = None
        self.explainer = None
        self.model_loaded: bool = False
        self.shap_available: bool = False
        self.load_error: Optional[str] = None
        self.shap_note: Optional[str] = None
        self.version_warning: Optional[str] = None
        self.model_name: str = "RandomForestClassifier"
        self.n_estimators: Optional[int] = None
        self.max_depth: Optional[int] = None
        self.n_features_in: Optional[int] = None
        self.phishing_class_index: int = 1
        self.shap_base_value: Optional[float] = None
        self.loaded_sklearn_version: Optional[str] = None

    def load(self) -> None:
        """Load the trained Random Forest artifact and initialize SHAP TreeExplainer."""
        self.model = None
        self.explainer = None
        self.model_loaded = False
        self.shap_available = False
        self.load_error = None
        self.version_warning = None
        self.shap_note = None

        if not self.model_path.exists():
            self.load_error = "Trained model artifact was not found. Prediction endpoints are unavailable."
            logger.error("Model file missing at configured MODEL_PATH.")
            return

        try:
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                loaded = joblib.load(self.model_path)

            for w in caught:
                msg = str(w.message)
                if "InconsistentVersionWarning" in type(w.category).__name__ or "Trying to unpickle" in msg:
                    self.version_warning = (
                        "Model artifact was serialized with a different scikit-learn version than the "
                        "current runtime. Retraining with the pinned runtime version is recommended."
                    )
                    logger.warning("scikit-learn version mismatch while loading model artifact.")

            n_features = getattr(loaded, "n_features_in_", None)
            if n_features is None:
                self.load_error = "Loaded model artifact does not expose n_features_in_."
                return

            if int(n_features) != len(FEATURE_NAMES):
                self.load_error = (
                    f"Model expects {n_features} features, but extractor provides {len(FEATURE_NAMES)}."
                )
                logger.error(self.load_error)
                return

            if not hasattr(loaded, "predict_proba"):
                self.load_error = "Loaded model artifact does not support probability predictions (predict_proba)."
                return

            classes = list(getattr(loaded, "classes_", [0, 1]))
            if 1 in classes:
                self.phishing_class_index = classes.index(1)
            else:
                self.phishing_class_index = min(1, len(classes) - 1)

            estimators = getattr(loaded, "estimators_", None)
            self.n_estimators = len(estimators) if estimators is not None else None
            self.max_depth = getattr(loaded, "max_depth", None)
            self.n_features_in = int(n_features)
            self.model_name = (
                f"RandomForest-{self.n_estimators}trees"
                if self.n_estimators
                else type(loaded).__name__
            )
            self.model = loaded
            self.model_loaded = True
            logger.info("Loaded %s (%d features).", self.model_name, self.n_features_in)
        except Exception:
            self.load_error = "Failed to load the trained model artifact."
            logger.exception("Failed to load model artifact.")
            return

        # Initialize SHAP TreeExplainer safely
        try:
            import shap  # type: ignore

            explainer = shap.TreeExplainer(self.model)
            ev = explainer.expected_value
            if isinstance(ev, (list, tuple, np.ndarray)):
                ev_arr = np.asarray(ev).flatten()
                base = float(ev_arr[self.phishing_class_index]) if len(ev_arr) > self.phishing_class_index else float(ev_arr[0])
            else:
                base = float(ev)

            self.explainer = explainer
            self.shap_base_value = round(base, 4)
            self.shap_available = True
            logger.info("SHAP TreeExplainer initialized (base_value=%.4f).", self.shap_base_value)
        except ImportError:
            self.shap_note = "SHAP library is not installed in the current runtime environment."
            logger.warning(self.shap_note)
        except Exception:
            self.shap_note = "SHAP explanations are unavailable for the current model/runtime combination."
            logger.exception("Failed to initialize SHAP TreeExplainer.")

    def _compute_shap(
        self, feat_arr: np.ndarray, feat_values: List[float]
    ) -> Tuple[List[ShapContribution], List[LegacyReason]]:
        if not self.shap_available or self.explainer is None:
            return [], []

        raw_shap = self.explainer.shap_values(feat_arr)
        if isinstance(raw_shap, list):
            sv = np.asarray(raw_shap[self.phishing_class_index]).flatten()
        elif hasattr(raw_shap, "ndim") and raw_shap.ndim == 3:
            sv = np.asarray(raw_shap[0, :, self.phishing_class_index]).flatten()
        elif hasattr(raw_shap, "ndim") and raw_shap.ndim == 2:
            sv = np.asarray(raw_shap[0]).flatten()
        else:
            sv = np.asarray(raw_shap).flatten()

        if len(sv) != len(FEATURE_NAMES):
            logger.warning("Unexpected SHAP vector length: %d", len(sv))
            return [], []

        # Order by largest absolute impact across ALL 25 features, return top 10 for rich UI inspection
        ranked_idx = np.argsort(np.abs(sv))[::-1][:10]
        contributions: List[ShapContribution] = []
        legacy_reasons: List[LegacyReason] = []

        for idx in ranked_idx:
            i = int(idx)
            val = round(float(sv[i]), 4)
            fname = FEATURE_NAMES[i]
            if val > 0:
                direction = "increases_risk"
            elif val < 0:
                direction = "decreases_risk"
            else:
                direction = "neutral"

            item = ShapContribution(
                feature=fname,
                label=FEATURE_METADATA[fname]["label"],
                value=float(feat_values[i]),
                shap_value=val,
                direction=direction,
                explanation=REASON_MAP.get(fname, f"Contribution from {fname}."),
            )
            contributions.append(item)

        # Keep top 5 legacy reasons (positive contributors first, else top absolute)
        pos = [c for c in contributions if c.shap_value > 0][:5]
        for c in (pos or contributions[:3]):
            legacy_reasons.append(
                LegacyReason(
                    feature=c.feature,
                    explanation=c.explanation,
                    shap_value=c.shap_value,
                )
            )

        return contributions, legacy_reasons

    @staticmethod
    def _risk_level(phishing_prob: float) -> str:
        if phishing_prob < 0.30:
            return "low"
        if phishing_prob < 0.60:
            return "medium"
        if phishing_prob < 0.85:
            return "high"
        return "critical"

    @staticmethod
    def build_invalid_response(validation: ValidationResult, latency_ms: float = 0.0) -> PredictionResponse:
        is_not_found = validation.error_code in ("domain_not_found", "dns_check_failed")
        return PredictionResponse(
            url=validation.submitted_url,
            normalized_url=None,
            validation_status="invalid",
            valid=False,
            domain_exists=validation.domain_exists,
            error_code=validation.error_code,
            hostname=validation.hostname,
            scheme=validation.scheme,
            timestamp=datetime.now(timezone.utc).isoformat(),
            label="Invalid URL",
            risk_score=None,
            confidence=None,
            confidence_note=(
                "No prediction was made because this domain could not be verified as an existing website."
                if is_not_found
                else "No prediction was generated because the input failed URL validation."
            ),
            risk_level="invalid",
            security_status="invalid_url",
            recommendation=RECOMMENDATION_NOT_FOUND if is_not_found else RECOMMENDATION_INVALID,
            features=[],
            explanations=[],
            reasons=[],
            shap_available=False,
            shap_base_value=None,
            shap_note=None,
            error_message=validation.error_message or "The provided input is not a valid URL. Please enter a properly formatted URL.",
            latency_ms=round(latency_ms, 2),
        )

    def predict_valid(self, validation: ValidationResult) -> PredictionResponse:
        """Run feature extraction, Random Forest inference, and SHAP on a validated URL."""
        if not self.model_loaded or self.model is None:
            raise ModelUnavailableError(self.load_error or "Model is not available.")

        t0 = time.perf_counter()

        feat_values, feat_detail_dicts = extract_detailed(validation.submitted_url)
        feat_arr = np.asarray(feat_values, dtype=float).reshape(1, -1)

        probs = self.model.predict_proba(feat_arr)[0]
        phishing_prob = float(probs[self.phishing_class_index])
        is_phishing = phishing_prob >= 0.5
        label = "Phishing" if is_phishing else "Legitimate"
        predicted_prob = phishing_prob if is_phishing else (1.0 - phishing_prob)

        contributions, legacy_reasons = self._compute_shap(feat_arr, feat_values)
        latency_ms = round((time.perf_counter() - t0) * 1000, 2)

        return PredictionResponse(
            url=validation.submitted_url,
            normalized_url=validation.normalized_url,
            validation_status="valid",
            valid=True,
            domain_exists=validation.domain_exists,
            error_code=None,
            hostname=validation.hostname,
            scheme=validation.scheme,
            timestamp=datetime.now(timezone.utc).isoformat(),
            label=label,
            risk_score=round(phishing_prob, 4),
            confidence=round(predicted_prob, 4),
            confidence_note=(
                "Class probability reported by the Random Forest model. "
                "This value is not a guaranteed probability that a website is safe or malicious."
            ),
            risk_level=self._risk_level(phishing_prob),
            security_status="phishing_detected" if is_phishing else "no_indicators_detected",
            recommendation=RECOMMENDATION_PHISHING if is_phishing else RECOMMENDATION_LEGITIMATE,
            features=[FeatureDetail(**d) for d in feat_detail_dicts],
            explanations=contributions,
            reasons=legacy_reasons,
            shap_available=self.shap_available,
            shap_base_value=self.shap_base_value,
            shap_note=self.shap_note,
            error_message=None,
            latency_ms=latency_ms,
        )

    def get_public_metadata(self) -> dict:
        """Return safe, non-sensitive public metadata about the ML model."""
        return {
            "model_loaded": self.model_loaded,
            "model_name": self.model_name,
            "algorithm": "RandomForestClassifier (scikit-learn)",
            "n_estimators": self.n_estimators,
            "max_depth": self.max_depth,
            "feature_count": len(FEATURE_NAMES),
            "feature_names": FEATURE_NAMES,
            "shap_available": self.shap_available,
            "shap_method": "SHAP TreeExplainer" if self.shap_available else None,
            "shap_note": self.shap_note,
            "version_warning": self.version_warning,
            "limitations": [
                "Model analyzes lexical and structural URL features only; it does not inspect page HTML, JavaScript, redirects, or SSL certificate chains.",
                "HTTPS presence is only one feature and does not guarantee a website is legitimate.",
                "Model probabilities are statistical outputs from the trained classifier and not a guarantee of safety.",
                "The repository's bundled dataset.csv and model/phishing_model.pkl were originally generated with synthetic placeholder data via train_model.py. Retrain with a real labeled phishing dataset (e.g., PhishTank/OpenPhish + Tranco) for production detection accuracy.",
            ],
        }
