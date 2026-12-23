import React, { useMemo, useState } from 'react';
import {
  IconAlertTriangle,
  IconArrowLeft,
  IconCheckCircle,
  IconShieldAlert,
} from './Icons';
import './ResultCard.css';

const CATEGORIES = ['All', 'Domain', 'Structure', 'Characters', 'Lexical', 'Keywords'];

function formatTimestamp(iso) {
  if (!iso) return '—';
  try {
    const d = new Date(iso);
    return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  } catch {
    return iso;
  }
}

function formatFeatureValue(name, value) {
  if (['has_ip_address', 'has_https', 'has_suspicious_keywords', 'tld_in_path', 'has_port', 'is_shortened'].includes(name)) {
    return value === 1 ? 'Yes (1)' : 'No (0)';
  }
  if (['digit_ratio', 'special_char_ratio', 'entropy'].includes(name)) {
    return Number(value).toFixed(4);
  }
  return String(value);
}

export default function ResultCard({ result, onAnalyzeAnother, onQuickAnalyze, backLabel = 'Analyze another URL' }) {
  const [selectedCategory, setSelectedCategory] = useState('All');
  const [showRaw, setShowRaw] = useState(false);

  const isInvalid = result.validation_status === 'invalid' || !result.valid;
  const isPhishing = !isInvalid && result.label === 'Phishing';

  const features = useMemo(() => result.features || [], [result.features]);
  const filteredFeatures = useMemo(() => {
    if (selectedCategory === 'All') return features;
    return features.filter((f) => f.category === selectedCategory);
  }, [features, selectedCategory]);

  const explanations = result.explanations || [];
  const maxAbsShap = useMemo(() => {
    if (!explanations.length) return 0.1;
    return Math.max(...explanations.map((e) => Math.abs(e.shap_value)), 0.01);
  }, [explanations]);

  const phishPct = result.risk_score != null ? (result.risk_score * 100).toFixed(1) : null;
  const legitPct = result.risk_score != null ? ((1 - result.risk_score) * 100).toFixed(1) : null;
  const confidencePct = result.confidence != null ? (result.confidence * 100).toFixed(1) : null;

  const tone = isInvalid ? 'invalid' : isPhishing ? 'phishing' : 'legitimate';

  return (
    <section className="result-page">
      <div className="result-toolbar">
        <button type="button" className="back-link-btn" onClick={onAnalyzeAnother}>
          <IconArrowLeft size={15} />
          <span>{backLabel}</span>
        </button>
        {result.latency_ms != null && (
          <span className="toolbar-meta">Analysis time: {result.latency_ms.toFixed(1)} ms</span>
        )}
      </div>

      {/* Verdict Banner */}
      <div className={`verdict-banner verdict-banner--${tone}`}>
        <div className="verdict-main">
          <div className={`verdict-icon-wrap verdict-icon-wrap--${tone}`}>
            {isInvalid ? (
              <IconAlertTriangle size={22} />
            ) : isPhishing ? (
              <IconShieldAlert size={22} />
            ) : (
              <IconCheckCircle size={22} />
            )}
          </div>
          <div>
            <div className="verdict-eyebrow">
              {isInvalid
                ? 'Validation Failed · ML Model Not Executed'
                : isPhishing
                  ? 'Security Status · Phishing Indicators Detected'
                  : 'Security Status · No Phishing Indicators Detected'}
            </div>
            <h2 className="verdict-title">
              {isInvalid ? 'Invalid URL' : isPhishing ? 'Phishing' : 'Legitimate'}
            </h2>
          </div>
        </div>

        <div className="verdict-badges">
          {!isInvalid && confidencePct !== null && (
            <div className="verdict-metric">
              <span className="verdict-metric-label">Model Class Probability</span>
              <span className="verdict-metric-value">{confidencePct}%</span>
            </div>
          )}
          <span className={`risk-badge risk-badge--${tone}`}>
            {isInvalid ? 'INVALID INPUT' : `${result.risk_level.toUpperCase()} RISK`}
          </span>
        </div>
      </div>

      {/* Security Recommendation */}
      <div className={`recommendation-box recommendation-box--${tone}`}>
        <div className="recommendation-title">Security Recommendation</div>
        <p className="recommendation-text">
          {result.error_message && isInvalid ? (
            <>
              <strong>{result.recommendation}</strong> {result.error_message}
            </>
          ) : (
            result.recommendation
          )}
        </p>
      </div>

      {/* URL Information Grid */}
      <div className="panel-card">
        <div className="panel-header">
          <h3 className="panel-title">URL Information</h3>
          <span className={`status-tag status-tag--${isInvalid ? 'invalid' : 'valid'}`}>
            {isInvalid ? 'Invalid syntax' : 'Valid syntax'}
          </span>
        </div>
        <div className="info-grid">
          <div className="info-item info-item--full">
            <span className="info-label">Submitted URL</span>
            <code className="info-value info-value--mono">{result.url || '(empty input)'}</code>
          </div>
          <div className="info-item">
            <span className="info-label">Validation Status</span>
            <span className="info-value">{isInvalid ? 'Invalid — rejected prior to ML inference' : 'Valid — parsed offline without network requests'}</span>
          </div>
          <div className="info-item">
            <span className="info-label">Extracted Hostname</span>
            <code className="info-value info-value--mono">{result.hostname || '—'}</code>
          </div>
          <div className="info-item">
            <span className="info-label">Scheme</span>
            <span className="info-value">
              {result.scheme ? `${result.scheme.toUpperCase()}${result.scheme === 'https' ? ' (not a guarantee of safety)' : ''}` : '—'}
            </span>
          </div>
          <div className="info-item">
            <span className="info-label">Detection Timestamp</span>
            <code className="info-value info-value--mono">{formatTimestamp(result.timestamp)}</code>
          </div>
        </div>
      </div>

      {/* Prediction Probabilities (valid URLs only) */}
      {!isInvalid && phishPct !== null && (
        <div className="panel-card">
          <div className="panel-header">
            <h3 className="panel-title">Random Forest Probability Output</h3>
            <span className="panel-subtitle">Threshold: P(Phishing) ≥ 50%</span>
          </div>

          <div className="prob-bar-block">
            <div className="prob-labels">
              <span className="prob-label-legit">Legitimate: <strong>{legitPct}%</strong></span>
              <span className="prob-label-phish">Phishing: <strong>{phishPct}%</strong></span>
            </div>
            <div className="prob-track" role="img" aria-label={`Phishing probability ${phishPct} percent`}>
              <div
                className={`prob-fill prob-fill--${isPhishing ? 'phishing' : 'legitimate'}`}
                style={{ width: `${Math.max(2, Number(phishPct))}%` }}
              />
              <span className="prob-threshold-mark" title="Decision boundary (50%)" />
            </div>
            <p className="prob-disclaimer">
              {result.confidence_note}
            </p>
          </div>
        </div>
      )}

      {/* SHAP Explainability */}
      {!isInvalid && (
        <div className="panel-card">
          <div className="panel-header">
            <div>
              <h3 className="panel-title">SHAP Feature Contributions</h3>
              <p className="panel-subtitle">
                Exact feature-level impact on this prediction (positive values push toward Phishing, negative toward Legitimate).
              </p>
            </div>
            {result.shap_available && result.shap_base_value != null && (
              <span className="base-val-pill">Base value: {result.shap_base_value.toFixed(4)}</span>
            )}
          </div>

          {result.shap_available && explanations.length > 0 ? (
            <div className="shap-list">
              {explanations.map((item) => {
                const widthPct = Math.min(100, (Math.abs(item.shap_value) / maxAbsShap) * 100);
                const isPos = item.shap_value > 0;
                const isNeg = item.shap_value < 0;
                return (
                  <div className="shap-row" key={item.feature}>
                    <div className="shap-info">
                      <div className="shap-title-line">
                        <span className="shap-label">{item.label}</span>
                        <code className="shap-key">{item.feature}</code>
                        <span className="shap-actual-val">
                          value: <code>{formatFeatureValue(item.feature, item.value)}</code>
                        </span>
                      </div>
                      <p className="shap-desc">{item.explanation}</p>
                    </div>

                    <div className="shap-bar-col">
                      <div className="shap-diverging-track">
                        <div className="shap-half shap-half--left">
                          {isNeg && (
                            <div
                              className="shap-bar shap-bar--neg"
                              style={{ width: `${widthPct}%` }}
                            />
                          )}
                        </div>
                        <div className="shap-zero-line" />
                        <div className="shap-half shap-half--right">
                          {isPos && (
                            <div
                              className="shap-bar shap-bar--pos"
                              style={{ width: `${widthPct}%` }}
                            />
                          )}
                        </div>
                      </div>
                      <span className={`shap-delta ${isPos ? 'is-pos' : isNeg ? 'is-neg' : 'is-zero'}`}>
                        {isPos ? '+' : ''}{item.shap_value.toFixed(4)}
                      </span>
                    </div>
                  </div>
                );
              })}
              <div className="shap-legend">
                <span className="legend-item"><span className="legend-swatch legend-swatch--neg" /> Toward Legitimate (−)</span>
                <span className="legend-item"><span className="legend-swatch legend-swatch--pos" /> Toward Phishing (+)</span>
              </div>
            </div>
          ) : (
            <div className="empty-explain-note">
              {result.shap_note || 'SHAP explanations are not available in this runtime environment.'}
            </div>
          )}
        </div>
      )}

      {/* Extracted 25-Feature Table */}
      {!isInvalid && features.length > 0 && (
        <div className="panel-card">
          <div className="panel-header panel-header--wrap">
            <div>
              <h3 className="panel-title">Extracted URL Features ({features.length})</h3>
              <p className="panel-subtitle">Exact lexical and structural inputs passed to the Random Forest model.</p>
            </div>
            <div className="filter-pills" role="tablist" aria-label="Filter features by category">
              {CATEGORIES.map((cat) => (
                <button
                  key={cat}
                  type="button"
                  role="tab"
                  aria-selected={selectedCategory === cat}
                  className={`filter-pill ${selectedCategory === cat ? 'is-active' : ''}`}
                  onClick={() => setSelectedCategory(cat)}
                >
                  {cat}
                </button>
              ))}
            </div>
          </div>

          <div className="table-scroll">
            <table className="feature-table">
              <thead>
                <tr>
                  <th>Feature</th>
                  <th>Key</th>
                  <th>Category</th>
                  <th className="th-right">Value</th>
                  <th>Description</th>
                </tr>
              </thead>
              <tbody>
                {filteredFeatures.map((f) => (
                  <tr key={f.name}>
                    <td className="td-feature-label">{f.label}</td>
                    <td><code className="td-code">{f.name}</code></td>
                    <td><span className="cat-badge">{f.category}</span></td>
                    <td className="td-right"><code className="td-val">{formatFeatureValue(f.name, f.value)}</code></td>
                    <td className="td-desc">{f.description}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Quick actions & Raw JSON */}
      <div className="result-footer-actions">
        <button type="button" className="btn-outline" onClick={() => setShowRaw((v) => !v)}>
          {showRaw ? 'Hide raw API response' : 'View raw API response'}
        </button>
        <button type="button" className="btn-primary-solid" onClick={onAnalyzeAnother}>
          Analyze another URL
        </button>
      </div>

      {showRaw && (
        <pre className="raw-json-block">{JSON.stringify(result, null, 2)}</pre>
      )}
    </section>
  );
}
