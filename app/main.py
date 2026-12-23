"""
PhishGuard API — app/main.py

Production-ready FastAPI backend:
  • Strict offline URL validation BEFORE any ML inference (no DNS / HTTP / SSRF)
  • Exact 25-feature extraction preserving model/phishing_model.pkl compatibility
  • Singleton Random Forest model loaded once at startup via lifespan
  • Real SHAP TreeExplainer per-prediction explanations (never fabricated)
  • Single (/predict) and batch (/predict/batch, up to 100 URLs) endpoints
  • Prometheus /metrics, /health, /features, and /model/info endpoints
  • Security headers, body size cap, rate limiting, and sanitized error handling
"""

from __future__ import annotations

import logging
import time
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config import (
    APP_DESCRIPTION,
    APP_TITLE,
    APP_VERSION,
    CORS_ORIGINS,
    LOG_LEVEL,
    MAX_BATCH_SIZE,
    MAX_REQUEST_BODY_BYTES,
    MAX_URL_LENGTH,
    MODEL_PATH,
    RATE_LIMIT_BATCH,
    RATE_LIMIT_PREDICT,
    RECOMMENDATION_INVALID,
    ROOT_PATH,
)
from app.features import FEATURE_NAMES, get_feature_catalog
from app.model_service import ModelService, ModelUnavailableError
from app.schemas import (
    BatchPredictionResponse,
    BatchRequest,
    BatchSummary,
    HealthResponse,
    PredictionResponse,
    URLRequest,
)
from app.validator import validate_url

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("phishguard.api")

START_TIME = time.time()
model_service = ModelService(MODEL_PATH)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    model_service.load()
    yield


app = FastAPI(
    title=APP_TITLE,
    description=APP_DESCRIPTION,
    version=APP_VERSION,
    root_path=ROOT_PATH,
    lifespan=lifespan,
)

# ── Rate Limiting (slowapi if installed) ──────────────────────────────────────
try:
    from slowapi import Limiter, _rate_limit_exceeded_handler
    from slowapi.errors import RateLimitExceeded
    from slowapi.util import get_remote_address

    limiter = Limiter(key_func=get_remote_address)
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

    def _apply_limit(rate: str):
        return limiter.limit(rate)

except ImportError:
    logger.warning("slowapi is not installed; rate limiting disabled.")

    def _apply_limit(_rate: str):
        def _decorator(fn):
            return fn
        return _decorator


# ── Prometheus Metrics (if installed) ─────────────────────────────────────────
try:
    from prometheus_fastapi_instrumentator import Instrumentator

    Instrumentator().instrument(app).expose(app, endpoint="/metrics", include_in_schema=False)
except ImportError:
    logger.warning("prometheus-fastapi-instrumentator is not installed; /metrics disabled.")


# ── CORS ──────────────────────────────────────────────────────────────────────
allow_wildcard = "*" in CORS_ORIGINS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"] if allow_wildcard else CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Accept"],
)


# ── Security Headers & Request Size Limit Middleware ──────────────────────────
@app.middleware("http")
async def security_middleware(request: Request, call_next):
    content_length: Optional[str] = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_REQUEST_BODY_BYTES:
                return JSONResponse(
                    status_code=413,
                    content={"detail": "Request payload exceeds the maximum allowed size."},
                )
        except ValueError:
            return JSONResponse(
                status_code=400,
                content={"detail": "Invalid Content-Length header."},
            )

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-XSS-Protection"] = "0"
    if request.url.path.startswith(("/predict", "/health", "/features", "/model")):
        response.headers["Cache-Control"] = "no-store"
    return response


# ── Sanitized Exception Handlers ──────────────────────────────────────────────
@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_request: Request, _exc: RequestValidationError):
    return JSONResponse(
        status_code=422,
        content={
            "detail": "Invalid request payload. Please verify the required JSON fields.",
            "validation_status": "invalid",
            "label": "Invalid URL",
            "recommendation": RECOMMENDATION_INVALID,
        },
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, _exc: Exception):
    logger.exception("Unhandled server exception.")
    return JSONResponse(
        status_code=500,
        content={"detail": "An internal server error occurred while processing the request."},
    )


# ── Routes ────────────────────────────────────────────────────────────────────
@app.get("/health", response_model=HealthResponse, tags=["System"])
def health():
    """Service health check and model readiness status."""
    return HealthResponse(
        status="ok" if model_service.model_loaded else "degraded",
        uptime_sec=round(time.time() - START_TIME, 1),
        model_loaded=model_service.model_loaded,
        model=model_service.model_name,
        shap_available=model_service.shap_available,
        feature_count=len(FEATURE_NAMES),
        version=APP_VERSION,
        model_warning=model_service.version_warning or model_service.load_error,
    )


@app.get("/features", tags=["Model"])
def feature_info():
    """Returns the exact 25 ordered features extracted for the Random Forest model."""
    return {
        "features": FEATURE_NAMES,
        "count": len(FEATURE_NAMES),
        "details": get_feature_catalog(),
    }


@app.get("/model/info", tags=["Model"])
def model_info():
    """Returns public metadata about the ML model, explainability, and limitations."""
    return model_service.get_public_metadata()


@app.post(
    "/predict",
    response_model=PredictionResponse,
    tags=["Detection"],
    responses={
        422: {"description": "Invalid URL syntax (ML model is NOT invoked)."},
        503: {"description": "Trained ML model is unavailable."},
    },
)
@_apply_limit(RATE_LIMIT_PREDICT)
def predict_endpoint(req: URLRequest, request: Request):
    """
    Validate a single URL offline and predict whether it is Phishing or Legitimate.
    Invalid URLs are rejected with HTTP 422 before the ML model is ever called.
    """
    t0 = time.perf_counter()
    validation = validate_url(req.url, max_length=MAX_URL_LENGTH)

    if not validation.is_valid:
        invalid_payload = model_service.build_invalid_response(
            validation, latency_ms=(time.perf_counter() - t0) * 1000
        )
        return JSONResponse(
            status_code=422,
            content={
                **invalid_payload.model_dump(),
                "detail": invalid_payload.error_message,
            },
        )

    try:
        return model_service.predict_valid(validation)
    except ModelUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post(
    "/predict/batch",
    response_model=BatchPredictionResponse,
    tags=["Detection"],
    responses={
        422: {"description": "Empty batch or batch exceeds maximum limit of 100 URLs."},
        503: {"description": "Trained ML model is unavailable."},
    },
)
@_apply_limit(RATE_LIMIT_BATCH)
def batch_predict_endpoint(req: BatchRequest, request: Request):
    """
    Validate and analyze up to 100 URLs.
    Invalid entries are clearly marked as 'Invalid URL' and are NOT passed to the ML model.
    """
    if not req.urls:
        raise HTTPException(status_code=422, detail="Please provide at least one URL.")
    if len(req.urls) > MAX_BATCH_SIZE:
        raise HTTPException(
            status_code=422,
            detail=f"Batch size cannot exceed {MAX_BATCH_SIZE} URLs.",
        )

    from concurrent.futures import ThreadPoolExecutor

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=min(10, len(req.urls))) as pool:
        validations = list(
            pool.map(lambda raw: validate_url(raw, max_length=MAX_URL_LENGTH), req.urls)
        )

    results = []
    valid_count = 0
    invalid_count = 0
    phishing_count = 0
    legitimate_count = 0

    for validation in validations:
        if not validation.is_valid:
            invalid_count += 1
            results.append(model_service.build_invalid_response(validation))
            continue

        valid_count += 1
        try:
            pred = model_service.predict_valid(validation)
        except ModelUnavailableError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

        if pred.label == "Phishing":
            phishing_count += 1
        else:
            legitimate_count += 1
        results.append(pred)

    summary = BatchSummary(
        total_submitted=len(req.urls),
        valid_count=valid_count,
        invalid_count=invalid_count,
        phishing_count=phishing_count,
        legitimate_count=legitimate_count,
    )

    return BatchPredictionResponse(
        summary=summary,
        results=results,
        latency_ms=round((time.perf_counter() - t0) * 1000, 2),
    )
