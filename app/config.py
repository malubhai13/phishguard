"""
app/config.py — Centralized environment-driven configuration for PhishGuard API.
"""

import os
from pathlib import Path
from typing import List


def _parse_origins(raw: str) -> List[str]:
    origins = [item.strip().rstrip("/") for item in raw.split(",") if item.strip()]
    return origins or ["http://localhost:3000", "http://127.0.0.1:3000"]


def _parse_bool(raw: str, default: bool = True) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


APP_TITLE: str = "PhishGuard API"
APP_VERSION: str = "2.1.0"
APP_DESCRIPTION: str = (
    "Phishing URL detection API: verifies URL syntax and domain existence via DNS-only "
    "lookup before extracting 25 URL features for the Random Forest classifier and SHAP."
)

ROOT_PATH: str = os.getenv("ROOT_PATH", "").strip()
LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO").upper()

# CORS: comma-separated list of allowed origins. Never combine wildcard "*" with credentials.
CORS_ORIGINS: List[str] = _parse_origins(
    os.getenv(
        "CORS_ORIGINS",
        "http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173",
    )
)

# Model artifact path
_DEFAULT_MODEL_PATH = Path(__file__).resolve().parent.parent / "model" / "phishing_model.pkl"
MODEL_PATH: Path = Path(os.getenv("MODEL_PATH", str(_DEFAULT_MODEL_PATH)))

# DNS domain existence verification (DNS A/AAAA lookup only — NEVER connects to the website)
ENABLE_DNS_CHECK: bool = _parse_bool(os.getenv("ENABLE_DNS_CHECK"), default=True)
DNS_TIMEOUT_SEC: float = float(os.getenv("DNS_TIMEOUT_SEC", "3.0"))

# Input & security limits
MAX_URL_LENGTH: int = int(os.getenv("MAX_URL_LENGTH", "2048"))
MAX_BATCH_SIZE: int = int(os.getenv("MAX_BATCH_SIZE", "100"))
MAX_REQUEST_BODY_BYTES: int = int(os.getenv("MAX_REQUEST_BODY_BYTES", str(256 * 1024)))

# Rate limiting strings (slowapi syntax)
RATE_LIMIT_PREDICT: str = os.getenv("RATE_LIMIT_PREDICT", "30/minute")
RATE_LIMIT_BATCH: str = os.getenv("RATE_LIMIT_BATCH", "10/minute")

# Standard recommendation copy
RECOMMENDATION_PHISHING: str = (
    "Potential phishing URL detected. Avoid entering passwords, payment information, "
    "or other sensitive data."
)
RECOMMENDATION_LEGITIMATE: str = (
    "No phishing indicators were detected by the current model. This does not guarantee "
    "that the website is safe."
)
RECOMMENDATION_INVALID: str = (
    "Invalid URL. Please enter a properly formatted URL."
)
RECOMMENDATION_NOT_FOUND: str = (
    "No active website was found at this domain. Check the spelling before trying again."
)
