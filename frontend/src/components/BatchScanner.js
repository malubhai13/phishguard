import React, { useMemo, useRef, useState } from 'react';
import { apiUrl } from '../config';
import { IconDownload } from './Icons';
import './BatchScanner.css';

const SAMPLE = [
  'https://github.com/scikit-learn/scikit-learn',
  'https://example.com',
  'http.url.com',
  'hello123',
].join('\n');

export default function BatchScanner({ onInspectResult }) {
  const [text, setText] = useState('');
  const [response, setResponse] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const lockRef = useRef(false);

  const lines = useMemo(
    () => text.split('\n').map((l) => l.trim()).filter(Boolean),
    [text]
  );

  const runBatch = async () => {
    if (loading || lockRef.current) return;
    if (!lines.length) {
      setError('Add at least one URL.');
      return;
    }
    if (lines.length > 100) {
      setError('Maximum 100 URLs at a time.');
      return;
    }

    lockRef.current = true;
    setLoading(true);
    setError('');
    setResponse(null);
    try {
      const res = await fetch(apiUrl('/predict/batch'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ urls: lines }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data?.detail || 'Something went wrong.');
        return;
      }
      setResponse(data);
    } catch {
      setError('Could not reach the API.');
    } finally {
      setLoading(false);
      lockRef.current = false;
    }
  };

  const results = response?.results || [];
  const summary = response?.summary;

  const exportCsv = () => {
    const header = 'URL,Status,Verdict,Score\n';
    const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const rows = results
      .map((r) => [esc(r.url), esc(r.validation_status), esc(r.label), r.risk_score ?? ''].join(','))
      .join('\n');
    const blob = new Blob([header + rows], { type: 'text/csv;charset=utf-8;' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'phishguard_results.csv';
    a.click();
    URL.revokeObjectURL(a.href);
  };

  return (
    <section className="batch-wrap">
      <div className="page-head">
        <h1 className="page-title">Batch check</h1>
        <p className="page-sub">One URL per line (up to 100). Non-existent domains are skipped automatically.</p>
      </div>

      <div className="detail-card">
        <div className="batch-top">
          <span className="batch-count">{lines.length} / 100</span>
          <div className="batch-links">
            <button type="button" className="text-toggle" onClick={() => setText(SAMPLE)} disabled={loading}>
              Load sample
            </button>
            <button type="button" className="text-toggle" onClick={() => { setText(''); setResponse(null); setError(''); }} disabled={loading}>
              Clear
            </button>
          </div>
        </div>

        <textarea
          className="batch-textarea"
          rows={7}
          placeholder={'https://example.com\nhttps://github.com\nhttp.url.com'}
          value={text}
          onChange={(e) => {
            setText(e.target.value);
            if (error) setError('');
          }}
          disabled={loading}
          spellCheck="false"
        />

        {error && <div className="field-error" role="alert">{error}</div>}

        <div className="batch-actions">
          {results.length > 0 && (
            <button type="button" className="outline-btn" onClick={exportCsv}>
              <IconDownload size={14} />
              <span>Export CSV</span>
            </button>
          )}
          <button
            id="batch-analyze-btn"
            type="button"
            className="primary-btn"
            onClick={runBatch}
            disabled={loading || !lines.length || lines.length > 100}
          >
            {loading ? 'Checking…' : 'Check all'}
          </button>
        </div>
      </div>

      {summary && (
        <>
          <div className="summary-strip">
            <div className="sum-item"><strong>{summary.total_submitted}</strong><span>Total</span></div>
            <div className="sum-item sum-item--safe"><strong>{summary.legitimate_count}</strong><span>Legitimate</span></div>
            <div className="sum-item sum-item--phish"><strong>{summary.phishing_count}</strong><span>Phishing</span></div>
            <div className="sum-item sum-item--warn"><strong>{summary.invalid_count}</strong><span>Not found / invalid</span></div>
          </div>

          <div className="detail-card table-card">
            <div className="table-scroll">
              <table className="clean-table">
                <thead>
                  <tr>
                    <th>URL</th>
                    <th>Result</th>
                    <th className="align-right">Score</th>
                  </tr>
                </thead>
                <tbody>
                  {results.map((r, i) => {
                    const isInv = r.validation_status === 'invalid';
                    const isNotFound = isInv && r.error_code === 'domain_not_found';
                    const tone = isInv ? 'invalid' : r.label === 'Phishing' ? 'phishing' : 'legitimate';
                    return (
                      <tr key={`${r.url}-${i}`} className="clickable-row" onClick={() => onInspectResult(r)}>
                        <td className="url-cell"><code>{r.url}</code></td>
                        <td>
                          <span className={`pill pill--${tone}`}>
                            {isNotFound ? 'Not found' : isInv ? 'Invalid' : r.label}
                          </span>
                        </td>
                        <td className="align-right">
                          <code>{r.risk_score != null ? `${(r.risk_score * 100).toFixed(0)}%` : '—'}</code>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </section>
  );
}
