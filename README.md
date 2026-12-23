# PhishGuard API

PhishGuard is a Machine Learning-based phishing URL detection platform built with **FastAPI**, **scikit-learn**, **SHAP**, and **React**.

**Live Demo:** https://phishhguard.netlify.app/

It validates submitted URLs offline (without DNS lookups or HTTP connections to suspicious sites), extracts 25 lexical and structural URL features, runs inference through the trained Random Forest model, and returns class probabilities with SHAP feature contributions when available.

---

## Architecture

```
User / Client
     │
     ▼
React Frontend (Analyze · Batch Scan · Results · Technology)
     │  HTTP JSON (relative paths via proxy / nginx / Netlify redirects)
     ▼
FastAPI Backend (app/main.py, port 8000)
  ├── GET  /health         → Service health, model status, uptime
  ├── GET  /features       → Ordered 25-feature contract & metadata
  ├── GET  /model/info     → Public model metadata & limitations
  ├── POST /predict        → Strict offline validation → 25 features → Random Forest → SHAP
  ├── POST /predict/batch  → Up to 100 URLs (invalid entries skipped safely)
  └── GET  /metrics        → Prometheus metrics endpoint
     │
     ├── app/validator.py     (pure-syntax offline URL validator — no DNS/SSRF)
     ├── app/features.py      (exact 25-feature extractor matching trained model)
     └── app/model_service.py (singleton RandomForest loader + SHAP TreeExplainer)
```

---

## Key Features

- **Strict Offline URL Validation**: Rejects empty inputs, malformed domains, invalid ports, invalid IP addresses, and unsupported schemes (`javascript:`, `ftp:`, `file:`, etc.) before calling the ML model.
- **No Network Calls / SSRF Protection**: Submitted URLs are never visited, rendered, or DNS-resolved by the backend.
- **25-Feature Random Forest Pipeline**: Preserves the exact 25-feature ordering expected by `model/phishing_model.pkl`.
- **Explainable Predictions**: Uses `shap.TreeExplainer` on the Python FastAPI backend to report positive and negative feature contributions alongside actual feature values. (In JS serverless runtimes where SHAP is unavailable, the API honestly reports `shap_available: false` instead of fabricating attributions.)
- **Batch Analysis (up to 100 URLs)**: Returns summary counts (`total_submitted`, `valid_count`, `invalid_count`, `phishing_count`, `legitimate_count`) plus individual results and CSV export. Invalid URLs are never passed to the model.
- **Security Hardening**: Security response headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store`), request payload size limit, configurable CORS origins, rate limiting (`slowapi`), and sanitized error handling.

---

## Tech Stack

- **Backend**: Python 3.11, FastAPI, Pydantic v2, Uvicorn, slowapi, prometheus-fastapi-instrumentator
- **ML & Explainability**: scikit-learn (`RandomForestClassifier`), joblib, NumPy, pandas, SHAP
- **Frontend**: React 18, custom CSS design system
- **Deployment & Ops**: Docker, Docker Compose, Nginx, GitHub Actions, Prometheus, Grafana, Netlify Functions (optional serverless runtime)

---

## Installation & Local Execution

### Option 1 — Python + Node (local development)

```bash
# 1. Create and activate virtual environment
python -m venv venv
# Windows PowerShell:
.\venv\Scripts\Activate.ps1
# macOS / Linux:
source venv/bin/activate

# 2. Install backend dependencies
pip install -r requirements.txt

# 3. Start FastAPI backend
uvicorn app.main:app --reload --port 8000

# 4. In a second terminal, start React frontend
cd frontend
npm install --legacy-peer-deps
npm start
```

Open:
- Frontend UI: `http://localhost:3000`
- Backend OpenAPI Docs: `http://localhost:8000/docs`
- Health Check: `http://localhost:8000/health`

### Option 2 — Docker Compose

```bash
docker compose up --build
```

Services:
- UI (Nginx + React): `http://localhost:3000`
- FastAPI Backend: `http://localhost:8000`
- API Docs: `http://localhost:8000/docs`
- Prometheus: `http://localhost:9090`
- Grafana: `http://localhost:3001`

---

## API Endpoints

### `POST /predict`
Validates a single URL offline and runs the Random Forest model if valid.

**Request:**
```json
{ "url": "https://example.com" }
```

**Valid Response (`200 OK`):**
Returns `url`, `normalized_url`, `validation_status` (`"valid"`), `hostname`, `scheme`, `timestamp`, `label` (`"Phishing"` or `"Legitimate"`), `risk_score` (`P(Phishing)`), `confidence` (predicted class probability), `risk_level`, `security_status`, `recommendation`, `features` (all 25 features), `explanations` (SHAP contributions), `shap_available`, `shap_base_value`, and `latency_ms`.

**Invalid Input Response (`422 Unprocessable Entity`):**
Inputs like `"hello123"` are rejected before calling the ML model and return:
```json
{
  "validation_status": "invalid",
  "valid": false,
  "label": "Invalid URL",
  "risk_score": null,
  "confidence": null,
  "error_message": "The provided input is not a valid URL. Please enter a properly formatted URL. (Domain must include a valid top-level domain (e.g., example.com).)",
  "recommendation": "Invalid URL. Please enter a properly formatted URL."
}
```

### `POST /predict/batch`
Accepts `{ "urls": ["...", "..."] }` (up to 100 URLs). Returns `{ "summary": {...}, "results": [...], "latency_ms": ... }`. Invalid entries are marked `"Invalid URL"` and never passed to the model.

### `GET /health`, `GET /features`, `GET /model/info`
Return live service readiness, the ordered 25-feature specification, and public model metadata/limitations.

---

## Model Workflow & 25 Features

Features are extracted in exact order by `app/features.py`:

| Group | Features |
|---|---|
| **Domain** | `domain_length`, `has_ip_address`, `has_https`, `num_subdomains`, `has_port`, `is_shortened` |
| **Structure** | `url_length`, `num_slashes`, `path_length`, `query_length`, `url_depth` |
| **Characters** | `num_dots`, `num_hyphens`, `num_underscores`, `num_at_signs`, `num_question_marks`, `num_equals`, `num_ampersands`, `num_digits` |
| **Lexical & Keywords** | `digit_ratio`, `entropy`, `special_char_ratio`, `has_suspicious_keywords`, `suspicious_keyword_count`, `tld_in_path` |

### Training Pipeline

```bash
python train_model.py --dataset path/to/real_labeled_urls.csv --export-json
```

The CSV must contain either `url` + `label` (0 = legitimate, 1 = phishing) or all 25 feature columns + `label`.

---

## Model Limitations & Important Transparency Notice

1. **Bundled Training Data**: The existing `dataset.csv` and `model/phishing_model.pkl` in this repository were originally generated by a synthetic Gaussian placeholder function (`N(0.3, 0.1)` vs `N(0.7, 0.2)`). Because those thresholds sit around `~0.5` rather than real URL feature distributions, **the bundled model is not reliable for real-world phishing detection** until retrained on a real labeled dataset (e.g., PhishTank/OpenPhish + Tranco).
2. **Legacy Artifact**: `model/train.py`, `model/model.pkl`, `model/scaler.pkl`, and `model/feature_names.pkl` belong to an older, incompatible 25-feature schema trained on 20 hardcoded URLs. The active backend uses `model/phishing_model.pkl` and `app/features.py`.
3. **Lexical Scope Only**: The classifier inspects URL strings only — it does not analyze page HTML, JavaScript, redirects, WHOIS age, or TLS certificate chains.
4. **HTTPS ≠ Safe**: Using HTTPS does not guarantee a site is legitimate.
5. **Probability ≠ Guarantee**: Reported model confidence reflects the Random Forest's class probability estimate, not a guarantee of safety.

---

## Running Tests

```bash
pip install pytest httpx
pytest tests/ -v
```

---

## Environment Variables

See `.env.example` for configurable backend and frontend variables (`CORS_ORIGINS`, `ROOT_PATH`, `MODEL_PATH`, `RATE_LIMIT_PREDICT`, `RATE_LIMIT_BATCH`, `REACT_APP_API_URL`, `GRAFANA_ADMIN_PASSWORD`).

---

## Deployment Notes

- **Docker / EC2**: `docker compose up -d --build` (uses Nginx to proxy `/predict`, `/health`, `/features`, `/model`, `/docs`, and `/metrics` to FastAPI).
- **Netlify**: `netlify.toml` builds `frontend/build` and deploys `netlify/functions/api.js` using `netlify/functions/model.json`. Note that the JavaScript serverless runtime uses the exact same offline validator and 25-feature extractor, and explicitly sets `shap_available: false` (run the Python FastAPI backend for SHAP TreeExplainer explanations).
- **GitHub Actions**: `.github/workflows/deploy.yml` runs unit/API tests, builds the React frontend, builds/pushes the Docker image, and deploys to EC2 on pushes to `main`.

---

## Author

**Anish Malu** — [GitHub](https://github.com/malubhai13) · [LinkedIn](https://linkedin.com/in/anish-malu13)
