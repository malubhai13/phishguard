import React from 'react';
import './Footer.css';

export default function Footer() {
  return (
    <footer className="footer">
      <div className="footer-inner">
        <span>PhishGuard · Built by Anish Malu</span>
        <span className="footer-links">
          <a href="https://github.com/malubhai13/phishguard" target="_blank" rel="noreferrer">GitHub</a>
          <span className="footer-dot">·</span>
          <a href="https://linkedin.com/in/anish-malu13" target="_blank" rel="noreferrer">LinkedIn</a>
        </span>
      </div>
    </footer>
  );
}
