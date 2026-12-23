import React from 'react';
import { ShieldLogo } from './Icons';
import './Navbar.css';

export default function Navbar({ activePage, onNavigate, apiStatus }) {
  const statusLabel =
    apiStatus === 'online' ? 'Online' : apiStatus === 'offline' ? 'Offline' : '…';

  return (
    <header className="navbar">
      <div className="navbar-inner">
        <button type="button" className="brand" onClick={() => onNavigate('home')}>
          <ShieldLogo size={20} />
          <span>PhishGuard</span>
        </button>

        <nav className="nav-group" aria-label="Main navigation">
          {[
            ['home', 'Check'],
            ['batch', 'Batch'],
            ['about', 'About'],
          ].map(([id, label]) => (
            <button
              key={id}
              type="button"
              id={`nav-${id}`}
              className={`nav-btn ${activePage === id || (id === 'home' && activePage === 'results') ? 'is-active' : ''}`}
              onClick={() => onNavigate(id)}
            >
              {label}
            </button>
          ))}
          <span className={`nav-status nav-status--${apiStatus}`} title={`API ${statusLabel}`}>
            <span className="nav-status-dot" />
            <span className="nav-status-label">{statusLabel}</span>
          </span>
        </nav>
      </div>
    </header>
  );
}
