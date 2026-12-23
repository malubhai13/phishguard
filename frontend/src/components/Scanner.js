import React, { useState, useRef } from 'react';
import { IconLink, IconSearch } from './Icons';
import './Scanner.css';

const SAMPLE_INPUTS = [
  { url: 'https://github.com/scikit-learn/scikit-learn', label: 'github.com/scikit-learn', kind: 'sample' },
  { url: 'http://secure-paypal-login.xyz/account/verify?id=12345', label: 'Suspicious keyword URL', kind: 'sample' },
  { url: 'http://192.168.1.1/banking/signin.php?user=update', label: 'Raw IP URL', kind: 'sample' },
  { url: 'hello123', label: 'hello123 (invalid)', kind: 'invalid' },
];

export default function Scanner({ onScan, loading, apiError, initialValue = '' }) {
  const [url, setUrl] = useState(initialValue);
  const [localError, setLocalError] = useState('');
  const submittingRef = useRef(false);

  const triggerScan = async (value) => {
    const trimmed = value.trim();
    if (!trimmed) {
      setLocalError('Please enter a URL to analyze.');
      return;
    }
    if (loading || submittingRef.current) return;

    submittingRef.current = true;
    setLocalError('');
    try {
      await onScan(trimmed);
    } finally {
      submittingRef.current = false;
    }
  };

  const handleSubmit = (e) => {
    e.preventDefault();
    triggerScan(url);
  };

  const handleSampleClick = (sampleUrl) => {
    setUrl(sampleUrl);
    triggerScan(sampleUrl);
  };

  return (
    <div className="scanner-card">
      <form className="scanner-form" onSubmit={handleSubmit} noValidate>
        <div className={`scanner-input-group ${localError ? 'has-error' : ''}`}>
          <span className="scanner-leading-icon" aria-hidden="true">
            <IconLink size={17} />
          </span>
          <input
            id="url-input"
            className="scanner-input"
            type="text"
            inputMode="url"
            autoComplete="off"
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck="false"
            placeholder="https://example.com/login"
            value={url}
            onChange={(e) => {
              setUrl(e.target.value);
              if (localError) setLocalError('');
            }}
            disabled={loading}
            aria-label="URL to analyze"
          />
          <button
            id="analyze-btn"
            className="scanner-submit-btn"
            type="submit"
            disabled={loading || !url.trim()}
          >
            {loading ? (
              <>
                <span className="btn-spinner" aria-hidden="true" />
                <span>Analyzing…</span>
              </>
            ) : (
              <>
                <IconSearch size={15} />
                <span>Analyze URL</span>
              </>
            )}
          </button>
        </div>

        {(localError || apiError) && (
          <div className="scanner-error" role="alert">
            {localError || apiError}
          </div>
        )}
      </form>

      <div className="scanner-meta-row">
        <div className="samples-group">
          <span className="samples-label">Try sample:</span>
          {SAMPLE_INPUTS.map((s) => (
            <button
              key={s.url}
              type="button"
              className={`sample-chip ${s.kind === 'invalid' ? 'sample-chip--invalid' : ''}`}
              onClick={() => handleSampleClick(s.url)}
              disabled={loading}
            >
              {s.label}
            </button>
          ))}
        </div>
        <span className="scanner-safety-note">
          Submitted URLs are never visited or opened by the server.
        </span>
      </div>
    </div>
  );
}
