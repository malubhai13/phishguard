import React from 'react';
import Scanner from './Scanner';
import { UnderlineAccent } from './Icons';
import './Hero.css';

export default function Hero({ onScan, loading, apiError, history, onSelectHistory }) {
  return (
    <section className="hero">
      <div className="hero-inner">
        <div className="hero-badge">
          <span className="hero-badge-dot" aria-hidden="true" />
          <span>Domain &amp; phishing check</span>
        </div>

        <h1 className="hero-title">
          Check a{' '}
          <span className="title-accent-word">
            link.
            <UnderlineAccent />
          </span>
        </h1>
        <p className="hero-sub">
          Verify the website exists first, then spot phishing signals in seconds.
        </p>

        <Scanner onScan={onScan} loading={loading} apiError={apiError} />

        <div className="steps-pills" aria-label="How it works">
          <div className="step-pill">
            <span className="step-num step-num--sage">1</span>
            <span>Verify domain</span>
          </div>
          <div className="step-pill">
            <span className="step-num step-num--ochre">2</span>
            <span>Check 25 signals</span>
          </div>
          <div className="step-pill">
            <span className="step-num step-num--clay">3</span>
            <span>Clear verdict</span>
          </div>
        </div>

        {history.length > 0 && (
          <div className="recent-wrap">
            <span className="recent-label">Recent</span>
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
