import React from 'react';
import { IconArrowRight } from './Icons';
import './HowItWorks.css';

const WORKFLOW_STEPS = [
  {
    step: '01',
    title: 'Offline Syntax Validation',
    desc: 'Every input is checked for scheme, hostname format, IP syntax, and port validity without DNS lookups or network requests.',
  },
  {
    step: '02',
    title: '25-Feature Extraction',
    desc: 'Valid URLs are parsed into 25 exact lexical and structural signals including length, entropy, subdomains, keywords, and ratios.',
  },
  {
    step: '03',
    title: 'Random Forest Inference',
    desc: 'The 200-tree scikit-learn classifier evaluates the ordered feature vector and outputs class probabilities for Phishing vs. Legitimate.',
  },
  {
    step: '04',
    title: 'SHAP Explainability',
    desc: 'SHAP TreeExplainer computes the positive and negative contribution of each feature for that individual prediction.',
  },
];

const FEATURE_GROUPS = [
  {
    category: 'Domain Signals',
    count: '6 features',
    items: 'domain_length, has_ip_address, has_https, num_subdomains, has_port, is_shortened',
  },
  {
    category: 'Structural Signals',
    count: '5 features',
    items: 'url_length, num_slashes, path_length, query_length, url_depth',
  },
  {
    category: 'Character Counts',
    count: '8 features',
    items: 'num_dots, num_hyphens, num_underscores, num_at_signs, num_question_marks, num_equals, num_ampersands, num_digits',
  },
  {
    category: 'Lexical & Keyword Signals',
    count: '6 features',
    items: 'digit_ratio, entropy, special_char_ratio, has_suspicious_keywords, suspicious_keyword_count, tld_in_path',
  },
];

const TECH_STACK = [
  { name: 'Python & FastAPI', role: 'REST API, Pydantic validation, security headers, rate limiting' },
  { name: 'scikit-learn', role: 'Random Forest classifier (200 decision trees, 25 URL features)' },
  { name: 'SHAP', role: 'TreeExplainer for per-prediction feature contribution analysis' },
  { name: 'React', role: 'Responsive frontend for single URL and batch analysis' },
  { name: 'Docker & Nginx', role: 'Containerized multi-stage deployment with reverse proxy' },
  { name: 'Prometheus & Grafana', role: 'API request metrics exposed via /metrics' },
];

export default function HowItWorks({ onNavigate }) {
  return (
    <div className="landing-sections">
      {/* Workflow */}
      <section className="content-band">
        <div className="band-inner">
          <div className="band-head">
            <span className="band-kicker">How It Works</span>
            <h2 className="band-title">A deterministic four-stage detection pipeline</h2>
            <p className="band-desc">
              Every step runs on the URL string itself — PhishGuard never opens, renders, or connects to submitted websites.
            </p>
          </div>
          <div className="workflow-grid">
            {WORKFLOW_STEPS.map((w) => (
              <article className="workflow-card" key={w.step}>
                <span className="workflow-step">{w.step}</span>
                <h3 className="workflow-title">{w.title}</h3>
                <p className="workflow-desc">{w.desc}</p>
              </article>
            ))}
          </div>
        </div>
      </section>

      {/* Feature Groups */}
      <section className="content-band content-band--alt">
        <div className="band-inner">
          <div className="band-head band-head--split">
            <div>
              <span className="band-kicker">Feature Engineering</span>
              <h2 className="band-title">25 URL features extracted per request</h2>
              <p className="band-desc">
                The model evaluates lexical patterns, URL structure, domain properties, and tracked security keywords in the exact order used during training.
              </p>
            </div>
            <button type="button" className="btn-outline" onClick={() => onNavigate('technology')}>
              <span>Explore full model spec</span>
              <IconArrowRight size={14} />
            </button>
          </div>

          <div className="group-grid">
            {FEATURE_GROUPS.map((g) => (
              <article className="group-card" key={g.category}>
                <div className="group-card-head">
                  <h3 className="group-title">{g.category}</h3>
                </div>
                <code className="group-items">{g.items}</code>
              </article>
            ))}
          </div>
        </div>
      </section>

      {/* Explainability */}
      <section className="content-band">
        <div className="band-inner">
          <div className="explain-split">
            <div>
              <span className="band-kicker">Explainability</span>
              <h2 className="band-title">Understand why the model flagged a link</h2>
              <p className="band-desc">
                Instead of returning an opaque score, PhishGuard uses SHAP TreeExplainer on the Python FastAPI backend to quantify how each extracted feature shifted the prediction toward Phishing or Legitimate.
              </p>
              <p className="band-note">
                If SHAP is unavailable in a particular runtime (such as a serverless JavaScript deployment), PhishGuard explicitly reports that state rather than fabricating feature attributions.
              </p>
            </div>
            <div className="explain-diagram" aria-label="Illustrative SHAP direction explanation">
              <div className="diagram-header">Reading SHAP contribution direction</div>
              <div className="diagram-row">
                <span className="diagram-tag diagram-tag--pos">+ Positive SHAP</span>
                <span className="diagram-text">Feature value pushed the model probability closer to <strong>Phishing</strong></span>
              </div>
              <div className="diagram-row">
                <span className="diagram-tag diagram-tag--neg">− Negative SHAP</span>
                <span className="diagram-text">Feature value pushed the model probability closer to <strong>Legitimate</strong></span>
              </div>
              <div className="diagram-row">
                <span className="diagram-tag diagram-tag--base">Base Value</span>
                <span className="diagram-text">Model&apos;s average training output before observing the URL&apos;s features</span>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Tech Stack */}
      <section className="content-band content-band--alt">
        <div className="band-inner">
          <div className="band-head">
            <span className="band-kicker">Technology Stack</span>
            <h2 className="band-title">Built with standard, auditable open-source tooling</h2>
          </div>
          <div className="tech-grid">
            {TECH_STACK.map((t) => (
              <div className="tech-item" key={t.name}>
                <div className="tech-name">{t.name}</div>
                <div className="tech-role">{t.role}</div>
              </div>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
}
