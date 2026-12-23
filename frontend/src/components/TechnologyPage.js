import React, { useEffect, useState } from 'react';
import { apiUrl } from '../config';
import { IconAlertTriangle } from './Icons';
import './TechnologyPage.css';

export default function TechnologyPage() {
  const [modelInfo, setModelInfo] = useState(null);
  const [features, setFeatures] = useState([]);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    Promise.all([
      fetch(apiUrl('/model/info')).then((r) => (r.ok ? r.json() : Promise.reject())),
      fetch(apiUrl('/features')).then((r) => (r.ok ? r.json() : Promise.reject())),
    ])
      .then(([mInfo, fInfo]) => {
        if (!active) return;
        setModelInfo(mInfo);
        setFeatures(fInfo.details || []);
      })
      .catch(() => {
        if (active) setError('Live model metadata could not be loaded because the backend API is currently offline.');
      });
    return () => { active = false; };
  }, []);

  return (
    <section className="tech-page">
      <div className="page-header">
        <h1 className="page-title">About &amp; Technology</h1>
        <p className="page-subtitle">
          Technical architecture, Random Forest modeling pipeline, feature schema, and known limitations of PhishGuard.
        </p>
      </div>

      {error && (
        <div className="recommendation-box recommendation-box--invalid" style={{ marginBottom: '1.5rem' }}>
          <div className="recommendation-title">API Offline</div>
          <p className="recommendation-text">{error}</p>
        </div>
      )}

      <div className="tech-overview-grid">
        <article className="panel-card">
          <h2 className="panel-title">What PhishGuard Does</h2>
          <p className="prose-text">
            PhishGuard evaluates URLs using offline lexical and structural analysis. When a user submits a link,
            the backend validates syntax first, rejects malformed or unsupported inputs without invoking the ML model,
            and extracts 25 ordered numeric features for valid HTTP/HTTPS URLs.
          </p>
        </article>

        <article className="panel-card">
          <h2 className="panel-title">Random Forest Classifier</h2>
          <p className="prose-text">
            The model is a scikit-learn <code>RandomForestClassifier</code> ensemble combining{' '}
            {modelInfo?.n_estimators ?? 200} decision trees. Each tree votes on the 25-feature vector, and the ensemble
            averages class probabilities via <code>predict_proba()</code>.
          </p>
        </article>

        <article className="panel-card">
          <h2 className="panel-title">Why Explainability Matters</h2>
          <p className="prose-text">
            Security decisions require context. Using SHAP (<code>TreeExplainer</code>), the FastAPI backend decomposes
            each prediction into exact per-feature contributions showing which signals increased or decreased the
            phishing probability relative to the model&apos;s base value.
          </p>
        </article>
      </div>

      {modelInfo && (
        <div className="panel-card">
          <div className="panel-header">
            <h2 className="panel-title">Live Model Status</h2>
            <span className={`status-tag status-tag--${modelInfo.model_loaded ? 'valid' : 'invalid'}`}>
              {modelInfo.model_loaded ? 'Model Loaded' : 'Model Unavailable'}
            </span>
          </div>
          <div className="info-grid">
            <div className="info-item">
              <span className="info-label">Artifact Identifier</span>
              <code className="info-value info-value--mono">{modelInfo.model_name}</code>
            </div>
            <div className="info-item">
              <span className="info-label">Algorithm</span>
              <span className="info-value">{modelInfo.algorithm}</span>
            </div>
            <div className="info-item">
              <span className="info-label">Input Features</span>
              <span className="info-value">{modelInfo.feature_count} ordered URL features</span>
            </div>
            <div className="info-item">
              <span className="info-label">SHAP Explainability</span>
              <span className="info-value">
                {modelInfo.shap_available ? modelInfo.shap_method : 'Unavailable in current runtime'}
              </span>
            </div>
          </div>

          {modelInfo.version_warning && (
            <div className="inline-warning">
              <IconAlertTriangle size={16} />
              <span>{modelInfo.version_warning}</span>
            </div>
          )}

          <div className="limitations-block">
            <h3 className="limitations-title">Model Limitations &amp; Transparency</h3>
            <ul className="limitations-list">
              {(modelInfo.limitations || []).map((line, idx) => (
                <li key={idx}>{line}</li>
              ))}
            </ul>
          </div>
        </div>
      )}

      {features.length > 0 && (
        <div className="panel-card">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Exact 25-Feature Contract</h2>
              <p className="panel-subtitle">Ordered feature vector expected by the trained model.</p>
            </div>
          </div>
          <div className="table-scroll">
            <table className="feature-table">
              <thead>
                <tr>
                  <th>#</th>
                  <th>Feature</th>
                  <th>Key</th>
                  <th>Category</th>
                  <th>Description</th>
                </tr>
              </thead>
              <tbody>
                {features.map((f) => (
                  <tr key={f.name}>
                    <td className="td-muted">{f.index + 1}</td>
                    <td className="td-feature-label">{f.label}</td>
                    <td><code className="td-code">{f.name}</code></td>
                    <td><span className="cat-badge">{f.category}</span></td>
                    <td className="td-desc">{f.description}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
}
