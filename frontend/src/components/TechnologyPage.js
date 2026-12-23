import React, { useEffect, useState } from 'react';
import { apiUrl } from '../config';
import './TechnologyPage.css';

export default function TechnologyPage() {
  const [info, setInfo] = useState(null);

  useEffect(() => {
    fetch(apiUrl('/model/info'))
      .then((r) => (r.ok ? r.json() : null))
      .then(setInfo)
      .catch(() => {});
  }, []);

  return (
    <section className="about-wrap">
      <div className="page-head">
        <h1 className="page-title">About PhishGuard</h1>
        <p className="page-sub">A simple, honest phishing link checker built with FastAPI, scikit-learn, and React.</p>
      </div>

      <div className="about-list">
        <div className="detail-card">
          <h2 className="about-h">1. Domain check first</h2>
          <p className="about-p">
            Before scoring any link, we validate its syntax and run a DNS lookup to confirm the domain actually exists.
            Dead or fake domains like <code>http.url.com</code> are stopped right away without running the model.
            We never open or fetch the target webpage itself.
          </p>
        </div>

        <div className="detail-card">
          <h2 className="about-h">2. How predictions work</h2>
          <p className="about-p">
            For real domains, we extract 25 URL signals (length, entropy, subdomains, special characters, keywords, and more)
            and pass them to a {info?.n_estimators ?? 200}-tree Random Forest classifier.
            On the Python FastAPI backend, SHAP explains which signals pushed the score up or down.
          </p>
        </div>

        <div className="detail-card">
          <h2 className="about-h">3. Honest limitations</h2>
          <p className="about-p">
            Scores are probabilities from URL structure alone — HTTPS does not guarantee safety, and no result guarantees a website is safe.
            Note that the currently bundled model artifact was originally trained on synthetic placeholder data and should be retrained on a real labeled phishing dataset for production accuracy.
          </p>
        </div>
      </div>
    </section>
  );
}
