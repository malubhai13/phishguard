import React, { useMemo, useState, useRef } from 'react';
import { apiUrl } from '../config';
import { IconDownload, IconSearch } from './Icons';
import './BatchScanner.css';

const SAMPLE_BATCH = [
  'https://github.com/scikit-learn/scikit-learn',
  'http://secure-paypal-login.xyz/account/verify?id=12345',
  'https://docs.python.org/3/library/os.html',
  'http://192.168.1.1/banking/signin.php?user=update',
  'hello123',
  'ftp://unsupported.example.com/file',
].join('\n');

export default function BatchScanner({ onInspectResult }) {
  const [text, setText] = useState('');
  const [response, setResponse] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [filter, setFilter] = useState('all');
  const submittingRef = useRef(false);

  const lines = useMemo(
    () => text.split('\n').map((l) => l.trim()).filter(Boolean),
    [text]
  );

  const handleAnalyze = async () => {
    if (loading || submittingRef.current) return;
    if (lines.length === 0) {
      setError('Enter at least one URL to analyze.');
      return;
    }
    if (lines.length > 100) {
      setError('Batch limit is 100 URLs per request.');
      return;
    }

    submittingRef.current = true;
    setLoading(true);
    setError('');
    setResponse(null);
    setFilter('all');

    try {
      const res = await fetch(apiUrl('/predict/batch'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ urls: lines }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data?.detail || 'Batch analysis failed.');
        return;
      }
      setResponse(data);
    } catch {
      setError('Could not reach the PhishGuard API. Verify the backend is running.');
    } finally {
      setLoading(false);
      submittingRef.current = false;
    }
  };

  const results = useMemo(() => response?.results || [], [response]);
  const filteredResults = useMemo(() => {
    if (filter === 'all') return results;
    if (filter === 'phishing') return results.filter((r) => r.label === 'Phishing');
    if (filter === 'legitimate') return results.filter((r) => r.label === 'Legitimate');
    if (filter === 'invalid') return results.filter((r) => r.validation_status === 'invalid');
    return results;
  }, [results, filter]);

  const exportCsv = () => {
    if (!results.length) return;
    const header = 'URL,Validation Status,Label,Hostname,Risk Level,Phishing Probability,Model Confidence,Timestamp\n';
    const escape = (val) => `"${String(val ?? '').replace(/"/g, '""')}"`;
    const rows = results
      .map((r) =>
        [
          escape(r.url),
          escape(r.validation_status),
          escape(r.label),
          escape(r.hostname || ''),
          escape(r.risk_level),
          r.risk_score ?? '',
          r.confidence ?? '',
          escape(r.timestamp),
        ].join(',')
      )
      .join('\n');
    const blob = new Blob([header + rows], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'phishguard_batch_results.csv';
    link.click();
    URL.revokeObjectURL(url);
  };

  const summary = response?.summary;

  return (
    <section className="batch-page">
      <div className="page-header">
        <h1 className="page-title">Batch URL Analysis</h1>
        <p className="page-subtitle">
          Submit up to 100 URLs (one per line). Every entry is validated offline before inference;
          invalid inputs are reported separately and never passed to the model.
        </p>
      </div>

      <div className="panel-card batch-card">
        <div className="batch-card-top">
          <label htmlFor="batch-textarea" className="batch-label">URL list</label>
          <div className="batch-top-actions">
            <button type="button" className="btn-ghost" onClick={() => setText(SAMPLE_BATCH)} disabled={loading}>
              Load sample batch
            </button>
            <button type="button" className="btn-ghost" onClick={() => { setText(''); setResponse(null); setError(''); }} disabled={loading}>
              Clear
            </button>
          </div>
        </div>

        <textarea
          id="batch-textarea"
          className="batch-textarea"
          rows={8}
          placeholder="https://example.com&#10;http://192.168.1.1/login&#10;hello123"
          value={text}
          onChange={(e) => {
            setText(e.target.value);
            if (error) setError('');
          }}
          disabled={loading}
          spellCheck="false"
        />

        <div className="batch-card-bottom">
          <span className={`line-counter ${lines.length > 100 ? 'is-over' : ''}`}>
            {lines.length} / 100 URLs
          </span>
          <div className="batch-submit-group">
            {results.length > 0 && (
              <button type="button" className="btn-outline" onClick={exportCsv}>
                <IconDownload size={14} />
                <span>Export CSV</span>
              </button>
            )}
            <button
              id="batch-analyze-btn"
              type="button"
              className="btn-primary-solid"
              onClick={handleAnalyze}
              disabled={loading || lines.length === 0 || lines.length > 100}
            >
              {loading ? (
                <>
                  <span className="btn-spinner" aria-hidden="true" />
                  <span>Analyzing…</span>
                </>
              ) : (
                <>
                  <IconSearch size={14} />
                  <span>Analyze Batch</span>
                </>
              )}
            </button>
          </div>
        </div>

        {error && <div className="scanner-error" role="alert">{error}</div>}
      </div>

      {summary && (
        <>
          <div className="kpi-grid">
            <div className="kpi-card">
              <span className="kpi-label">Total Submitted</span>
              <span className="kpi-value">{summary.total_submitted}</span>
            </div>
            <div className="kpi-card">
              <span className="kpi-label">Valid URLs</span>
              <span className="kpi-value">{summary.valid_count}</span>
            </div>
            <div className="kpi-card kpi-card--amber">
              <span className="kpi-label">Invalid URLs</span>
              <span className="kpi-value">{summary.invalid_count}</span>
            </div>
            <div className="kpi-card kpi-card--red">
              <span className="kpi-label">Phishing</span>
              <span className="kpi-value">{summary.phishing_count}</span>
            </div>
            <div className="kpi-card kpi-card--green">
              <span className="kpi-label">Legitimate</span>
              <span className="kpi-value">{summary.legitimate_count}</span>
            </div>
          </div>

          <div className="panel-card">
            <div className="panel-header panel-header--wrap">
              <div>
                <h2 className="panel-title">Results ({filteredResults.length})</h2>
                <p className="panel-subtitle">
                  Completed in {response.latency_ms.toFixed(1)} ms · Click any row to view full analysis.
                </p>
              </div>
              <div className="filter-pills">
                {[
                  ['all', `All (${results.length})`],
                  ['phishing', `Phishing (${summary.phishing_count})`],
                  ['legitimate', `Legitimate (${summary.legitimate_count})`],
                  ['invalid', `Invalid (${summary.invalid_count})`],
                ].map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    className={`filter-pill ${filter === key ? 'is-active' : ''}`}
                    onClick={() => setFilter(key)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div className="table-scroll">
              <table className="batch-table">
                <thead>
                  <tr>
                    <th>#</th>
                    <th>Submitted URL</th>
                    <th>Verdict</th>
                    <th>Hostname</th>
                    <th className="th-right">P(Phishing)</th>
                    <th className="th-right">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredResults.map((item, idx) => {
                    const rowTone =
                      item.validation_status === 'invalid'
                        ? 'invalid'
                        : item.label === 'Phishing'
                          ? 'phishing'
                          : 'legitimate';
                    return (
                      <tr
                        key={`${item.url}-${idx}`}
                        className="batch-row"
                        onClick={() => onInspectResult(item)}
                      >
                        <td className="td-muted">{idx + 1}</td>
                        <td className="td-url-cell" title={item.url}>
                          <code>{item.url}</code>
                        </td>
                        <td>
                          <span className={`verdict-chip verdict-chip--${rowTone}`}>
                            {item.label}
                          </span>
                        </td>
                        <td className="td-muted">
                          <code>{item.hostname || 'Model skipped'}</code>
                        </td>
                        <td className="td-right">
                          <code>
                            {item.risk_score != null ? `${(item.risk_score * 100).toFixed(1)}%` : '—'}
                          </code>
                        </td>
                        <td className="td-right">
                          <button
                            type="button"
                            className="row-inspect-btn"
                            onClick={(e) => {
                              e.stopPropagation();
                              onInspectResult(item);
                            }}
                          >
                            Details
                          </button>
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
