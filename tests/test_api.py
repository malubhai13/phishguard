"""
tests/test_api.py — Comprehensive unit & API tests for PhishGuard.

Run with:
    pytest tests/ -v
"""

import os
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.config import RECOMMENDATION_INVALID, RECOMMENDATION_LEGITIMATE, RECOMMENDATION_PHISHING
from app.features import FEATURE_NAMES, extract, extract_dict
from app.validator import validate_url

# ── Offline URL Validator Unit Tests ──────────────────────────────────────────

@pytest.mark.parametrize(
    "url,expected_host,expected_scheme",
    [
        ("https://example.com", "example.com", "https"),
        ("http://www.google.com/search?q=python", "www.google.com", "http"),
        ("HTTPS://GITHUB.COM/scikit-learn", "github.com", "https"),
        ("example.com", "example.com", "http"),
        ("example.com:8080/login", "example.com", "http"),
        ("http://192.168.1.1/banking/signin.php?user=update", "192.168.1.1", "http"),
        ("http://[2001:db8::1]:8443/path", "2001:db8::1", "http"),
        ("http://user@secure-login.example.com/verify", "secure-login.example.com", "http"),
    ],
)
def test_validator_accepts_valid_urls(url, expected_host, expected_scheme):
    res = validate_url(url, verify_dns=False)
    assert res.is_valid is True
    assert res.hostname == expected_host
    assert res.scheme == expected_scheme
    assert res.error_message is None


def test_validator_rejects_nonexistent_domain():
    with patch("app.validator.check_domain_exists", return_value=(False, "domain_not_found")):
        res = validate_url("http.url.com", verify_dns=True)
        assert res.is_valid is False
        assert res.domain_exists is False
        assert res.error_code == "domain_not_found"


def test_validator_accepts_resolved_domain():
    with patch("app.validator.check_domain_exists", return_value=(True, "resolved")):
        res = validate_url("https://github.com/scikit-learn", verify_dns=True)
        assert res.is_valid is True
        assert res.domain_exists is True


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "hello123",
        "not a url with spaces",
        "javascript:alert(1)",
        "ftp://example.com/file",
        "file:///etc/passwd",
        "data:text/html,<script>alert(1)</script>",
        "mailto:user@example.com",
        "http://",
        "https://",
        "//example.com",
        "http://.com",
        "http://example.",
        "http://-invalid.com",
        "http://invalid-.com",
        "http://exa..mple.com",
        "http://999.999.1.1/login",
        "http://123.456/path",
        "http://example.com:abc",
        "http://example.com:99999",
        "http://example.com:0",
        "http://example.c",
        "https://" + "a" * 2050 + ".com",
    ],
)
def test_validator_rejects_invalid_urls(bad_url):
    res = validate_url(bad_url, verify_dns=False)
    assert res.is_valid is False
    assert res.error_message


# ── Feature Extraction Consistency Tests ──────────────────────────────────────

def test_feature_count_and_order():
    assert len(FEATURE_NAMES) == 25
    vec = extract("https://www.google.com/search?q=python")
    assert len(vec) == 25
    assert all(isinstance(v, (int, float)) for v in vec)
    assert dict(zip(FEATURE_NAMES, vec)) == extract_dict("https://www.google.com/search?q=python")


def test_feature_https_parsing_accuracy():
    assert extract_dict("https://example.com")["has_https"] == 1
    assert extract_dict("HTTPS://EXAMPLE.COM")["has_https"] == 1
    # Query string containing https:// must NOT count as HTTPS scheme
    assert extract_dict("http://example.com?next=https://bank.com")["has_https"] == 0
    # Host starting with "https" without scheme must NOT count as HTTPS scheme
    assert extract_dict("https-login.example.com")["has_https"] == 0


def test_feature_ip_and_keywords_and_port():
    feats = extract_dict("http://192.168.1.1:8080/paypal/login?verify=1")
    assert feats["has_ip_address"] == 1
    assert feats["num_subdomains"] == 0
    assert feats["has_port"] == 1
    assert feats["has_suspicious_keywords"] == 1
    assert feats["suspicious_keyword_count"] == 3


def test_feature_shortener_and_tld_in_path():
    feats = extract_dict("http://bit.ly/paypal.com/update")
    assert feats["is_shortened"] == 1
    assert feats["tld_in_path"] == 1


# ── FastAPI Endpoint Tests (skipped cleanly if fastapi/httpx not installed) ───

fastapi = pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app, model_service  # noqa: E402


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as tc:
        yield tc


def test_health_endpoint(client):
    r = client.get("/health")
    assert r.status_code == 200
    data = r.json()
    assert data["status"] in ("ok", "degraded")
    assert data["feature_count"] == 25
    assert "uptime_sec" in data


def test_features_endpoint(client):
    r = client.get("/features")
    assert r.status_code == 200
    data = r.json()
    assert data["count"] == 25
    assert data["features"] == FEATURE_NAMES
    assert len(data["details"]) == 25


def test_model_info_endpoint(client):
    r = client.get("/model/info")
    assert r.status_code == 200
    data = r.json()
    assert data["feature_count"] == 25
    assert "limitations" in data


def test_predict_empty_rejected(client):
    r = client.post("/predict", json={"url": "   "})
    assert r.status_code == 422
    data = r.json()
    assert data["validation_status"] == "invalid"
    assert data["label"] == "Invalid URL"
    assert data["risk_score"] is None
    assert data["recommendation"] == RECOMMENDATION_INVALID


def test_predict_invalid_url_skips_model(client):
    with patch.object(model_service, "predict_valid", wraps=model_service.predict_valid) as spy:
        r = client.post("/predict", json={"url": "hello123"})
        assert r.status_code == 422
        data = r.json()
        assert data["validation_status"] == "invalid"
        assert data["label"] == "Invalid URL"
        assert data["valid"] is False
        assert data["risk_score"] is None
        assert data["confidence"] is None
        assert "not a valid URL" in data["error_message"]
        spy.assert_not_called()


def test_predict_valid_url_returns_structured_output(client):
    if not model_service.model_loaded:
        pytest.skip("Model artifact not loaded in this environment")
    r = client.post("/predict", json={"url": "http://secure-paypal-login.xyz/account/verify?id=12345"})
    assert r.status_code == 200
    data = r.json()
    assert data["validation_status"] == "valid"
    assert data["valid"] is True
    assert data["hostname"] == "secure-paypal-login.xyz"
    assert data["label"] in ("Phishing", "Legitimate")
    assert 0.0 <= data["risk_score"] <= 1.0
    assert 0.0 <= data["confidence"] <= 1.0
    assert len(data["features"]) == 25
    assert data["recommendation"] in (RECOMMENDATION_PHISHING, RECOMMENDATION_LEGITIMATE)
    assert "timestamp" in data


def test_batch_predict_mixed_valid_and_invalid(client):
    if not model_service.model_loaded:
        pytest.skip("Model artifact not loaded in this environment")
    urls = [
        "https://github.com/scikit-learn/scikit-learn",
        "hello123",
        "http://192.168.1.1/banking/signin.php?user=update",
        "ftp://bad-scheme.example.com/file",
    ]
    r = client.post("/predict/batch", json={"urls": urls})
    assert r.status_code == 200
    data = r.json()
    summary = data["summary"]
    assert summary["total_submitted"] == 4
    assert summary["valid_count"] == 2
    assert summary["invalid_count"] == 2
    assert summary["phishing_count"] + summary["legitimate_count"] == 2
    assert len(data["results"]) == 4
    assert data["results"][1]["validation_status"] == "invalid"
    assert data["results"][1]["risk_score"] is None
    assert data["results"][3]["validation_status"] == "invalid"


def test_batch_limit_enforced(client):
    r = client.post("/predict/batch", json={"urls": ["https://example.com"] * 101})
    assert r.status_code == 422


def test_batch_empty_rejected(client):
    r = client.post("/predict/batch", json={"urls": []})
    assert r.status_code == 422


def test_unexpected_payload_rejected_cleanly(client):
    r = client.post("/predict", json={"wrong_field": 123})
    assert r.status_code == 422
    assert "traceback" not in r.text.lower()


def test_missing_model_service_reports_cleanly():
    from app.model_service import ModelService

    svc = ModelService(Path("model/does_not_exist_12345.pkl"))
    svc.load()
    assert svc.model_loaded is False
    assert svc.shap_available is False
    assert svc.load_error is not None
    assert "does_not_exist" not in svc.load_error
