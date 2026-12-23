import React from 'react';
import Scanner from './Scanner';
import './Hero.css';

export default function Hero({ onScan, loading, apiError, history, onSelectHistory }) {
  return (
    <section className="hero">
      <div className="hero-inner">
        <h1 className="hero-title">Check a link.</h1>
        <p className="hero-sub">
          We first verify that the website actually exists, then check it for phishing signals.
        </p>

        <Scanner onScan={onScan} loading={loading} apiError={apiError} />

        <div className="steps-inline" aria-label="How it works">
          <span>1. Verify domain exists</span>
          <span className="steps-sep" aria-hidden="true">·</span>
          <span>2. Analyze 25 URL signals</span>
          <span className="steps-sep" aria-hidden="true">·</span>
          <span>3. Explain the result</span>
        </div>

        {history.length > 0 && (
          <div className="recent-wrap">
            <span className="recent-label">Recent:</span>
            {history.slice(0, 4).map((item, idx) => (
              <button
                key={`${item.timestamp}-${idx}`}
                type="button"
                className={`recent-chip recent-chip--${
                  item.validation_status === 'invalid'
                    ? 'invalid'
                    : item.label === 'Phishing'
                      ? 'phishing'
                      : 'legitimate'
                }`}
                onClick={() => onSelectHistory(item)}
                title={item.url}
              >
                <span className="recent-dot" />
                <span>{item.hostname || item.url}</span>
              </button>
            ))}
          </div>
        )}
      </div>
    </section>
  );
}
