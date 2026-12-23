import React, { useMemo, useState } from 'react';
import {
  IconAlertTriangle,
  IconArrowLeft,
  IconCheckCircle,
  IconShieldAlert,
} from './Icons';
import './ResultCard.css';

function formatTime(iso) {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString(undefined, {
      dateStyle: 'medium',
      timeStyle: 'short',
    });
  } catch {
    return iso;
  }
}

function formatVal(name, val) {
  if (['has_ip_address', 'has_https', 'has_suspicious_keywords', 'tld_in_path', 'has_port', 'is_shortened'].includes(name)) {
    return val === 1 ? 'Yes' : 'No';
  }
  if (['digit_ratio', 'special_char_ratio', 'entropy'].includes(name)) {
    return Number(val).toFixed(3);
  }
  return String(val);
}

export default function ResultCard({ result, onAnalyzeAnother, backLabel = 'Check another link' }) {
  const [showFeatures, setShowFeatures] = useState(false);
  const [showRaw, setShowRaw] = useState(false);

  const isInvalid = result.validation_status === 'invalid' || !result.valid;
  const isNotFound = isInvalid && (result.error_code === 'domain_not_found' || result.error_code === 'dns_check_failed');
  const isPhishing = !isInvalid && result.label === 'Phishing';
  const tone = isInvalid ? 'invalid' : isPhishing ? 'phishing' : 'legitimate';

  const explanations = result.explanations || [];
  const maxAbsShap = useMemo(
    () => (explanations.length ? Math.max(...explanations.map((e) => Math.abs(e.shap_value)), 0.01) : 0.1),
    [explanations]
  );

  const phishPct = result.risk_score != null ? (result.risk_score * 100).toFixed(1) : null;
  const verdictHeading = isNotFound
    ? 'Website not found'
    : isInvalid
      ? 'Invalid URL'
      : isPhishing
        ? 'Likely phishing'
        : 'Looks legitimate';

  const statusText = isNotFound
    ? 'Domain could not be resolved'
    : isInvalid
      ? 'Invalid format'
      : result.domain_exists === true
        ? 'Active domain verified'
        : 'Valid URL';

  return (
    <section className="result-wrap">
      <div className="result-top">
        <button type="button" className="back-btn" onClick={onAnalyzeAnother}>
          <IconArrowLeft size={15} />
          <span>{backLabel}</span>
        </button>
        {result.latency_ms != null && (
          <span className="result-time">{Math.round(result.latency_ms)} ms</span>
        )}
      </div>

      <div className={`verdict-card verdict-card--${tone}`}>
        <div className="verdict-left">
          <div className={`verdict-icon verdict-icon--${tone}`}>
            {isInvalid ? (
              <IconAlertTriangle size={20} />
            ) : isPhishing ? (
              <IconShieldAlert size={20} />
            ) : (
              <IconCheckCircle size={20} />
            )}
          </div>
          <div>
            <h1 className="verdict-title">{verdictHeading}</h1>
            <p className="verdict-sub">
              {isInvalid ? (result.error_message || result.recommendation) : result.recommendation}
            </p>
          </div>
        </div>

        {!isInvalid && phishPct !== null && (
          <div className="verdict-score">
            <span className="score-num">{phishPct}%</span>
            <span className="score-cap">phishing score</span>
          </div>
        )}
      </div>

      <div className="meta-card">
        <div className="meta-row meta-row--full">
          <span className="meta-key">URL</span>
          <code className="meta-val meta-val--mono">{result.url || '(empty)'}</code>
        </div>
        <div className="meta-row">
          <span className="meta-key">Domain</span>
          <code className="meta-val meta-val--mono">{result.hostname || '—'}</code>
        </div>
        <div className="meta-row">
          <span className="meta-key">Status</span>
          <span className="meta-val">{statusText}</span>
        </div>
        <div className="meta-row">
          <span className="meta-key">Checked</span>
          <span className="meta-val">{formatTime(result.timestamp)}</span>
        </div>
      </div>

      {!isInvalid && phishPct !== null && (
        <div className="detail-card">
          <div className="detail-head">
            <span className="detail-title">Model score</span>
            <span className="detail-note">
              Not a guarantee of safety
            </span>
          </div>
          <div className="meter-track" role="img" aria-label={`Phishing score ${phishPct} percent`}>
            <div
              className={`meter-fill meter-fill--${tone}`}
              style={{ width: `${Math.max(2, Number(phishPct))}%` }}
            />
            <span className="meter-mid" />
          </div>
          <div className="meter-labels">
            <span>0% · Legitimate</span>
            <span>50%</span>
            <span>100% · Phishing</span>
          </div>
        </div>
      )}

      {!isInvalid && (
        <div className="detail-card">
          <div className="detail-head">
            <span className="detail-title">Why this score</span>
            {result.shap_available && result.shap_base_value != null && (
              <span className="detail-note">Base {result.shap_base_value.toFixed(3)}</span>
            )}
          </div>

          {result.shap_available && explanations.length > 0 ? (
            <div className="shap-list">
              {explanations.slice(0, 6).map((item) => {
                const width = Math.min(100, (Math.abs(item.shap_value) / maxAbsShap) * 100);
                const isPos = item.shap_value > 0;
                return (
                  <div className="shap-item" key={item.feature}>
                    <div className="shap-meta">
                      <span className="shap-name">{item.label}</span>
                      <span className="shap-val">{formatVal(item.feature, item.value)}</span>
                    </div>
                    <div className="shap-bar-wrap">
                      <div className="shap-bar-track">
                        <div
                          className={`shap-bar-fill ${isPos ? 'is-pos' : 'is-neg'}`}
                          style={{ width: `${width}%` }}
                        />
                      </div>
                      <span className={`shap-num ${isPos ? 'is-pos' : 'is-neg'}`}>
                        {isPos ? '+' : ''}{item.shap_value.toFixed(3)}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            <p className="quiet-note">
              Detailed SHAP explanations run on the Python FastAPI backend and aren&apos;t available in the serverless runtime.
            </p>
          )}
        </div>
      )}

      <div className="toggles-row">
        {!isInvalid && result.features && result.features.length > 0 && (
          <button
            type="button"
            className="text-toggle"
            onClick={() => setShowFeatures((v) => !v)}
          >
            {showFeatures ? 'Hide 25 URL details' : 'Show all 25 URL details'}
          </button>
        )}
        <button type="button" className="text-toggle" onClick={() => setShowRaw((v) => !v)}>
          {showRaw ? 'Hide raw JSON' : 'View raw JSON'}
        </button>
      </div>

      {!isInvalid && showFeatures && (
        <div className="detail-card table-card">
          <div className="table-scroll">
            <table className="clean-table">
              <thead>
                <tr>
                  <th>Signal</th>
                  <th className="align-right">Value</th>
                </tr>
              </thead>
              <tbody>
                {result.features.map((f) => (
                  <tr key={f.name}>
                    <td>
                      <div className="sig-name">{f.label}</div>
                      <div className="sig-desc">{f.description}</div>
                    </td>
                    <td className="align-right">
                      <code className="sig-val">{formatVal(f.name, f.value)}</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {showRaw && <pre className="raw-box">{JSON.stringify(result, null, 2)}</pre>}
    </section>
  );
}
