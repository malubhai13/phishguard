import React from 'react';
import { ShieldLogo } from './Icons';
import './Footer.css';

export default function Footer({ onNavigate }) {
  return (
    <footer className="footer-shell">
      <div className="footer-inner">
        <div className="footer-top">
          <div className="footer-brand-col">
            <div className="footer-brand">
              <ShieldLogo size={18} />
              <span>PhishGuard</span>
            </div>
            <p className="footer-tagline">
              Lexical URL analysis powered by a 25-feature Random Forest classifier
              and SHAP explainability.
            </p>
          </div>

          <div className="footer-nav-col">
            <div className="footer-col-title">Platform</div>
            <button type="button" className="footer-nav-btn" onClick={() => onNavigate('home')}>URL Analyzer</button>
            <button type="button" className="footer-nav-btn" onClick={() => onNavigate('batch')}>Batch Scan</button>
            <button type="button" className="footer-nav-btn" onClick={() => onNavigate('technology')}>Technology &amp; Model</button>
          </div>

          <div className="footer-nav-col">
            <div className="footer-col-title">Developer</div>
            <a href="https://github.com/malubhai13" target="_blank" rel="noreferrer" className="footer-ext-link">GitHub</a>
            <a href="https://linkedin.com/in/anish-malu13" target="_blank" rel="noreferrer" className="footer-ext-link">LinkedIn</a>
          </div>
        </div>

        <div className="footer-bottom">
          <span>Built by Anish Malu · PhishGuard API</span>
          <span className="footer-disclaimer">
            Predictions reflect model output on URL syntax features only and do not guarantee website safety.
          </span>
        </div>
      </div>
    </footer>
  );
}
