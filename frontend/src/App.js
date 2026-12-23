import React, { useEffect, useState } from 'react';
import Navbar from './components/Navbar';
import Hero from './components/Hero';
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

  useEffect(() => {
    let active = true;
    fetch(apiUrl('/health'))
      .then((res) => (res.ok ? res.json() : Promise.reject()))
      .then(() => active && setApiStatus('online'))
      .catch(() => active && setApiStatus('offline'));
    return () => { active = false; };
  }, []);

  const navigate = (page) => {
    setApiError('');
    setActivePage(page);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const showResult = (data, fromPage) => {
    setResult(data);
    setPreviousPage(fromPage);
    setHistory((prev) => [data, ...prev.filter((i) => i.url !== data.url)].slice(0, 8));
    setActivePage('results');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleScan = async (rawUrl) => {
    setApiError('');
    const check = validateUrlClient(rawUrl);

    if (!check.valid) {
      showResult(buildLocalInvalidResult(rawUrl, check.error), 'home');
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

      if (res.status === 422 && data?.validation_status === 'invalid') {
        showResult(data, 'home');
        return;
      }

      if (!res.ok) {
        setApiError(data?.detail || 'Could not check this URL.');
        return;
      }

      showResult(data, 'home');
    } catch {
      setApiError('Could not reach the API. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="app">
      <Navbar activePage={activePage} onNavigate={navigate} apiStatus={apiStatus} />

      <main className="app-main">
        {activePage === 'home' && (
          <Hero
            onScan={handleScan}
            loading={loading}
            apiError={apiError}
            history={history}
            onSelectHistory={(item) => showResult(item, 'home')}
          />
        )}

        {activePage === 'results' && result && (
          <div className="container">
            <ResultCard
              result={result}
              backLabel={previousPage === 'batch' ? 'Back to batch' : 'Check another link'}
              onAnalyzeAnother={() => navigate(previousPage)}
            />
          </div>
        )}

        {activePage === 'batch' && (
          <div className="container">
            <BatchScanner
              onInspectResult={(item) => {
                setResult(item);
                setPreviousPage('batch');
                setActivePage('results');
                window.scrollTo({ top: 0, behavior: 'smooth' });
              }}
            />
          </div>
        )}

        {activePage === 'about' && (
          <div className="container">
            <TechnologyPage />
          </div>
        )}
      </main>

      <Footer />
    </div>
  );
}
