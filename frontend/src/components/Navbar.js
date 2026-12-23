import React from 'react';
import { ShieldLogo } from './Icons';
import { apiUrl } from '../config';
import './Navbar.css';

const NAV_ITEMS = [
  { id: 'home', label: 'Analyze' },
  { id: 'batch', label: 'Batch Scan' },
  { id: 'technology', label: 'Technology' },
];

export default function Navbar({ activePage, onNavigate, apiStatus, healthInfo }) {
  const statusLabel =
    apiStatus === 'online'
      ? healthInfo?.model_loaded === false
        ? 'Model Unavailable'
        : 'API Online'
      : apiStatus === 'offline'
        ? 'API Offline'
        : 'Connecting…';

  const statusTone =
    apiStatus === 'online'
      ? healthInfo?.model_loaded === false
        ? 'degraded'
        : 'online'
      : apiStatus === 'offline'
        ? 'offline'
        : 'checking';

  return (
    <header className="navbar-shell">
      <div className="navbar-inner">
        <button
          type="button"
          className="brand-btn"
          onClick={() => onNavigate('home')}
          aria-label="PhishGuard Home"
        >
          <ShieldLogo size={22} />
          <span className="brand-wordmark">PhishGuard</span>
        </button>

        <nav className="nav-links" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              id={`nav-${item.id}`}
              className={`nav-link ${activePage === item.id || (item.id === 'home' && activePage === 'results') ? 'is-active' : ''}`}
              onClick={() => onNavigate(item.id)}
            >
              {item.label}
            </button>
          ))}
          <a
            href={apiUrl('/docs')}
            target="_blank"
            rel="noreferrer"
            className="nav-link nav-link--external"
          >
            API Docs
          </a>
        </nav>

        <div className={`api-pill api-pill--${statusTone}`} title={healthInfo?.model ? `Model: ${healthInfo.model}` : statusLabel}>
          <span className="api-pill-dot" />
          <span className="api-pill-text">{statusLabel}</span>
        </div>
      </div>
    </header>
  );
}
