import React, { useEffect, useState } from 'react';
import Navbar from './components/Navbar';
import Hero from './components/Hero';
import HowItWorks from './components/HowItWorks';
import ResultCard from './components/ResultCard';
import BatchScanner from './components/BatchScanner';
import TechnologyPage from './components/TechnologyPage';
import Footer from './components/Footer';
import { apiUrl } from './config';
import { buildLocalInvalidResult, validateUrlClient } from './utils/urlValidator';
import './App.css';

export default function App() {
  const [activePage, setActivePage] = useState('home');
  const [result, setResult] = useState(null);
  const [previousPage, setPreviousPage] = useState('home');
  const [loading, setLoading] = useState(false);
  const [apiError, setApiError] = useState('');
  const [history, setHistory] = useState([]);
  const [apiStatus, setApiStatus] = useState('checking');
  const [healthInfo, setHealthInfo] = useState(null);

  useEffect(() => {
    let active = true;
    fetch(apiUrl('/health'))
      .then((res) => (res.ok ? res.json() : Promise.reject(new Error('unhealthy'))))
      .then((data) => {
        if (!active) return;
        setHealthInfo(data);
        setApiStatus('online');
      })
      .catch(() => {
        if (!active) return;
        setApiStatus('offline');
      });
    return () => { active = false; };
  }, []);

  const navigate = (page) => {
    setApiError('');
    setActivePage(page);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const recordResult = (data, fromPage) => {
    setResult(data);
    setPreviousPage(fromPage);
    setHistory((prev) => [data, ...prev.filter((i) => i.url !== data.url || i.timestamp !== data.timestamp)].slice(0, 10));
    setActivePage('results');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleScan = async (rawUrl) => {
    setApiError('');
    const check = validateUrlClient(rawUrl);

    // Client-side immediate invalid URL handling (never invokes ML model)
    if (!check.valid) {
      recordResult(buildLocalInvalidResult(rawUrl, check.error), 'home');
      return;
    }

    setLoading(true);
    try {
      const res = await fetch(apiUrl('/predict'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: check.submitted }),
      });

      const data = await res.json();

      // Backend returned structured Invalid URL response (HTTP 422)
      if (res.status === 422 && data?.validation_status === 'invalid') {
        recordResult(data, 'home');
        return;
      }

      if (!res.ok) {
        setApiError(data?.detail || 'Prediction request failed. Please try again.');
        return;
      }

      recordResult(data, 'home');
    } catch {
      setApiError('Unable to reach the PhishGuard backend API. Ensure the server is running.');
    } finally {
      setLoading(false);
    }
  };

  const handleInspectBatchItem = (item) => {
    setResult(item);
    setPreviousPage('batch');
    setActivePage('results');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleSelectHistory = (item) => {
    setResult(item);
    setPreviousPage('home');
    setActivePage('results');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  return (
    <div className="app-shell">
      <Navbar
        activePage={activePage}
        onNavigate={navigate}
        apiStatus={apiStatus}
        healthInfo={healthInfo}
      />

      <main className="app-main">
        {activePage === 'home' && (
          <>
            <Hero
              onScan={handleScan}
              loading={loading}
              apiError={apiError}
              history={history}
              onSelectHistory={handleSelectHistory}
            />
            <HowItWorks onNavigate={navigate} />
          </>
        )}

        {activePage === 'results' && result && (
          <div className="page-container">
            <ResultCard
              result={result}
              backLabel={previousPage === 'batch' ? 'Back to batch results' : 'Analyze another URL'}
              onAnalyzeAnother={() => navigate(previousPage)}
            />
          </div>
        )}

        {activePage === 'batch' && (
          <div className="page-container">
            <BatchScanner onInspectResult={handleInspectBatchItem} />
          </div>
        )}

        {activePage === 'technology' && (
          <div className="page-container">
            <TechnologyPage />
          </div>
        )}
      </main>

      <Footer onNavigate={navigate} />
    </div>
  );
}
