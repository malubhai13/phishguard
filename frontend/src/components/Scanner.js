import React, { useState, useRef } from 'react';
import './Scanner.css';

const EXAMPLES = [
  { url: 'https://github.com/scikit-learn/scikit-learn', label: 'github.com' },
  { url: 'https://example.com', label: 'example.com' },
  { url: 'http.url.com', label: 'http.url.com (not real)' },
  { url: 'hello123', label: 'hello123 (invalid)' },
];

export default function Scanner({ onScan, loading, apiError }) {
  const [url, setUrl] = useState('');
  const [localError, setLocalError] = useState('');
  const lockRef = useRef(false);

  const run = async (value) => {
    const trimmed = value.trim();
    if (!trimmed) {
      setLocalError('Paste a URL first.');
      return;
    }
    if (loading || lockRef.current) return;
    lockRef.current = true;
    setLocalError('');
    try {
      await onScan(trimmed);
    } finally {
      lockRef.current = false;
    }
  };

  return (
    <div className="scanner">
      <form
        className={`scanner-box ${localError ? 'has-error' : ''}`}
        onSubmit={(e) => {
          e.preventDefault();
          run(url);
        }}
        noValidate
      >
        <input
          id="url-input"
          className="scanner-input"
          type="text"
          inputMode="url"
          autoComplete="off"
          autoCorrect="off"
          autoCapitalize="none"
          spellCheck="false"
          placeholder="https://example.com"
          value={url}
          onChange={(e) => {
            setUrl(e.target.value);
            if (localError) setLocalError('');
          }}
          disabled={loading}
          aria-label="URL to check"
        />
        <button
          id="analyze-btn"
          className="scanner-btn"
          type="submit"
          disabled={loading || !url.trim()}
        >
          {loading ? (
            <>
              <span className="spinner" aria-hidden="true" />
              <span>Checking…</span>
            </>
          ) : (
            'Check'
          )}
        </button>
      </form>

      {(localError || apiError) && (
        <div className="field-error" role="alert">
          {localError || apiError}
        </div>
      )}

      <div className="examples">
        <span className="examples-label">Try:</span>
        {EXAMPLES.map((ex) => (
          <button
            key={ex.url}
            type="button"
            className="example-btn"
            onClick={() => {
              setUrl(ex.url);
              run(ex.url);
            }}
            disabled={loading}
          >
            {ex.label}
          </button>
        ))}
      </div>
    </div>
  );
}
