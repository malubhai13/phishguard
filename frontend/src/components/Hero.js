import React from 'react';
import Scanner from './Scanner';
import { IconLock } from './Icons';
import './Hero.css';

export default function Hero({ onScan, loading, apiError, history, onSelectHistory }) {
  return (
    <section className="hero-section">
      <div className="hero-inner">
        <div className="hero-eyebrow">
          <IconLock size={13} />
          <span>Offline Lexical &amp; Structural URL Analysis</span>
        </div>

        <h1 className="hero-title">Know What&apos;s Behind Every Link.</h1>
        <p className="hero-subtitle">
          Analyze suspicious URLs using machine learning and understand the signals
          behind every prediction.
        </p>

        <Scanner onScan={onScan} loading={loading} apiError={apiError} />

        {history.length > 0 && (
          <div className="recent-strip">
            <span className="recent-label">Recent in this session:</span>
            <div className="recent-list">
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
                  <span className="recent-url">{item.hostname || item.url}</span>
                </button>
              ))}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
