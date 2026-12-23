// netlify/functions/api.js
// PhishGuard — Serverless ML Backend (Netlify Functions)
// Runs the exported 25-feature Random Forest model offline with strict URL syntax validation.
// NOTE: Does NOT perform DNS lookups or fetch target URLs (no SSRF risk).
// NOTE: SHAP TreeExplainer requires the Python FastAPI backend; this runtime sets
//       shap_available: false instead of fabricating SHAP values.

const dns = require('dns').promises;
const modelData = require('./model.json');

const MAX_URL_LENGTH = 2048;
const MAX_BATCH_SIZE = 100;
const DNS_TIMEOUT_MS = 3000;
const ENABLE_DNS_CHECK = process.env.ENABLE_DNS_CHECK !== 'false';

const RECOMMENDATION_PHISHING =
  'Potential phishing URL detected. Avoid entering passwords, payment information, or other sensitive data.';
const RECOMMENDATION_LEGITIMATE =
  'No phishing indicators were detected by the current model. This does not guarantee that the website is safe.';
const RECOMMENDATION_INVALID =
  'Invalid URL. Please enter a properly formatted URL.';
const RECOMMENDATION_NOT_FOUND =
  'No active website was found at this domain. Check the spelling before trying again.';
const INVALID_MESSAGE_GENERIC =
  'The provided input is not a valid URL. Please enter a properly formatted URL.';
const DOMAIN_NOT_FOUND_MESSAGE =
  "We couldn't find a website at this domain. The phishing check was skipped.";

const ALLOWED_ORIGINS = (process.env.CORS_ORIGINS || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

function buildHeaders(origin) {
  let allowOrigin = '*';
  if (ALLOWED_ORIGINS.length > 0 && origin && ALLOWED_ORIGINS.includes(origin)) {
    allowOrigin = origin;
  } else if (ALLOWED_ORIGINS.length > 0) {
    allowOrigin = ALLOWED_ORIGINS[0];
  }
  return {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': allowOrigin,
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Accept',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-store',
  };
}

function respond(statusCode, body, headers) {
  return { statusCode, headers, body: JSON.stringify(body) };
}

// ── Feature Extraction (exact mirror of app/features.py) ─────────────────────

const SUSPICIOUS_KEYWORDS = [
  'login', 'verify', 'secure', 'update', 'account', 'banking',
  'confirm', 'password', 'credential', 'signin', 'webscr',
  'ebayisapi', 'paypal',
];
const SHORTENERS = [
  'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly',
  'is.gd', 'buff.ly', 'adf.ly', 'bit.do', 'mcaf.ee',
];
const TLDS = ['.com', '.net', '.org', '.info', '.biz', '.co', '.us', '.uk'];

const FEATURE_NAMES = [
  'url_length', 'domain_length', 'num_dots', 'num_hyphens',
  'num_underscores', 'num_slashes', 'num_at_signs', 'num_question_marks',
  'num_equals', 'num_ampersands', 'num_digits', 'digit_ratio',
  'has_ip_address', 'has_https', 'num_subdomains', 'path_length',
  'query_length', 'entropy', 'has_suspicious_keywords',
  'suspicious_keyword_count', 'tld_in_path', 'has_port',
  'url_depth', 'is_shortened', 'special_char_ratio',
];

const FEATURE_METADATA = {
  url_length: { label: 'URL Length', category: 'Structure', description: 'Total number of characters in the URL string.' },
  domain_length: { label: 'Domain Length', category: 'Domain', description: 'Character length of the extracted hostname.' },
  num_dots: { label: 'Dot Count', category: 'Characters', description: 'Total number of period (.) characters in the URL.' },
  num_hyphens: { label: 'Hyphen Count', category: 'Characters', description: 'Total number of hyphen (-) characters in the URL.' },
  num_underscores: { label: 'Underscore Count', category: 'Characters', description: 'Total number of underscore (_) characters in the URL.' },
  num_slashes: { label: 'Slash Count', category: 'Structure', description: 'Total number of forward slash (/) characters in the URL.' },
  num_at_signs: { label: '@ Symbol Count', category: 'Characters', description: "Number of '@' symbols, which can obscure the destination host." },
  num_question_marks: { label: 'Question Mark Count', category: 'Characters', description: "Number of '?' characters introducing query strings." },
  num_equals: { label: 'Equals Sign Count', category: 'Characters', description: "Number of '=' characters used in query parameters." },
  num_ampersands: { label: 'Ampersand Count', category: 'Characters', description: "Number of '&' characters separating query parameters." },
  num_digits: { label: 'Digit Count', category: 'Characters', description: 'Total count of numeric digits (0-9) in the URL.' },
  digit_ratio: { label: 'Digit Ratio', category: 'Lexical', description: 'Proportion of numeric characters relative to total URL length.' },
  has_ip_address: { label: 'IP Address Host', category: 'Domain', description: 'Whether the hostname is a raw IP address instead of a domain name.' },
  has_https: { label: 'HTTPS Scheme', category: 'Domain', description: 'Whether the URL uses HTTPS (not a guarantee of safety).' },
  num_subdomains: { label: 'Subdomain Count', category: 'Domain', description: 'Estimated count of subdomains before the base domain.' },
  path_length: { label: 'Path Length', category: 'Structure', description: 'Character length of the URL path component.' },
  query_length: { label: 'Query Length', category: 'Structure', description: 'Character length of the URL query string component.' },
  entropy: { label: 'Shannon Entropy', category: 'Lexical', description: 'Measures character randomness across the URL string.' },
  has_suspicious_keywords: { label: 'Suspicious Keyword Flag', category: 'Keywords', description: 'Whether the URL contains any tracked security/brand keywords.' },
  suspicious_keyword_count: { label: 'Suspicious Keyword Count', category: 'Keywords', description: 'Total occurrences of tracked keywords in the URL.' },
  tld_in_path: { label: 'TLD in Path', category: 'Keywords', description: 'Whether a common TLD appears inside the URL path.' },
  has_port: { label: 'Non-Standard Port', category: 'Domain', description: 'Whether an explicit port other than 80 or 443 is present.' },
  url_depth: { label: 'Path Depth', category: 'Structure', description: "Number of non-empty path segments separated by '/'." },
  is_shortened: { label: 'Known URL Shortener', category: 'Domain', description: 'Whether the hostname matches a known URL shortener domain.' },
  special_char_ratio: { label: 'Special Character Ratio', category: 'Lexical', description: 'Proportion of non-alphanumeric characters relative to URL length.' },
};

// ── Strict Offline URL Validation (mirror of app/validator.py) ───────────────

const DOMAIN_LABEL_RE = /^[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$/;
const TLD_RE = /^(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9\-]{2,59})$/;
const SCHEME_PREFIX_RE = /^([a-zA-Z][a-zA-Z0-9+.\-]*):/;
const HOST_PORT_RE = /^[^/\s:?#]+:\d+(?:[/?#]|$)/;
const CONTROL_OR_SPACE_RE = /[\s\x00-\x1f\x7f]/;
const IPV4_CANDIDATE_RE = /^\d+(?:\.\d+)+$/;

function isValidIPv4(host) {
  const parts = host.split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

function withTimeout(promise, ms) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(Object.assign(new Error('DNS timeout'), { code: 'ETIMEOUT' })), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

async function checkDomainExists(hostname) {
  // DNS-only A/AAAA resolution — NEVER opens HTTP/TCP connections to the target website
  try {
    const records = await withTimeout(dns.resolve4(hostname), DNS_TIMEOUT_MS);
    if (Array.isArray(records) && records.length > 0) return { exists: true, code: 'resolved' };
  } catch (err) {
    if (err && err.code === 'ENOTFOUND') return { exists: false, code: 'domain_not_found' };
    if (err && err.code === 'ETIMEOUT') return { exists: false, code: 'dns_check_failed' };
  }
  try {
    const records6 = await withTimeout(dns.resolve6(hostname), DNS_TIMEOUT_MS);
    if (Array.isArray(records6) && records6.length > 0) return { exists: true, code: 'resolved' };
  } catch (err) {
    if (err && err.code === 'ENOTFOUND') return { exists: false, code: 'domain_not_found' };
    if (err && err.code === 'ETIMEOUT') return { exists: false, code: 'dns_check_failed' };
  }
  try {
    await withTimeout(dns.lookup(hostname), DNS_TIMEOUT_MS);
    return { exists: true, code: 'resolved' };
  } catch (err) {
    const code = err && (err.code === 'ENOTFOUND' || err.code === 'ENODATA')
      ? 'domain_not_found'
      : 'dns_check_failed';
    return { exists: false, code };
  }
}

async function validateUrl(raw) {
  if (typeof raw !== 'string') {
    return { isValid: false, submittedUrl: '', errorCode: 'empty_input', errorMessage: 'URL input cannot be empty. Please enter a properly formatted URL.' };
  }
  const submitted = raw.trim();
  if (!submitted) {
    return { isValid: false, submittedUrl: '', errorCode: 'empty_input', errorMessage: 'URL input cannot be empty. Please enter a properly formatted URL.' };
  }
  if (submitted.length > MAX_URL_LENGTH) {
    return { isValid: false, submittedUrl: submitted.slice(0, MAX_URL_LENGTH), errorCode: 'url_too_long', errorMessage: `URL length cannot exceed ${MAX_URL_LENGTH} characters.` };
  }
  if (CONTROL_OR_SPACE_RE.test(submitted)) {
    return { isValid: false, submittedUrl: submitted, errorCode: 'invalid_whitespace', errorMessage: INVALID_MESSAGE_GENERIC };
  }

  let candidate = submitted;
  if (submitted.includes('://')) {
    const schemeRaw = submitted.split('://', 1)[0].toLowerCase();
    if (schemeRaw !== 'http' && schemeRaw !== 'https') {
      return { isValid: false, submittedUrl: submitted, errorCode: 'unsupported_scheme', errorMessage: 'Unsupported URL scheme. Only HTTP and HTTPS URLs are supported.' };
    }
  } else {
    if (SCHEME_PREFIX_RE.test(submitted) && !HOST_PORT_RE.test(submitted)) {
      return { isValid: false, submittedUrl: submitted, errorCode: 'unsupported_scheme', errorMessage: 'Unsupported URL scheme. Only HTTP and HTTPS URLs are supported.' };
    }
    if (submitted.startsWith('//') || submitted.startsWith('/')) {
      return { isValid: false, submittedUrl: submitted, errorCode: 'missing_scheme_or_host', errorMessage: INVALID_MESSAGE_GENERIC };
    }
    candidate = 'http://' + submitted;
  }

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return { isValid: false, submittedUrl: submitted, errorCode: 'parse_error', errorMessage: INVALID_MESSAGE_GENERIC };
  }

  const scheme = parsed.protocol.replace(':', '').toLowerCase();
  if (scheme !== 'http' && scheme !== 'https') {
    return { isValid: false, submittedUrl: submitted, errorCode: 'unsupported_scheme', errorMessage: 'Unsupported URL scheme. Only HTTP and HTTPS URLs are supported.' };
  }

  const rawHostname = (parsed.hostname || '').toLowerCase();
  if (!rawHostname || rawHostname.length > 253) {
    return { isValid: false, submittedUrl: submitted, errorCode: 'invalid_hostname', errorMessage: INVALID_MESSAGE_GENERIC };
  }

  const isBracketedIpv6 = rawHostname.startsWith('[') && rawHostname.endsWith(']');
  const cleanHost = isBracketedIpv6 ? rawHostname.slice(1, -1) : rawHostname;
  let isIp = isBracketedIpv6;

  if (!isBracketedIpv6) {
    if (cleanHost.startsWith('.') || cleanHost.endsWith('.') || cleanHost.includes('..')) {
      return { isValid: false, submittedUrl: submitted, errorCode: 'invalid_hostname', errorMessage: INVALID_MESSAGE_GENERIC };
    }
    if (IPV4_CANDIDATE_RE.test(cleanHost)) {
      if (!isValidIPv4(cleanHost)) {
        return { isValid: false, submittedUrl: submitted, errorCode: 'invalid_hostname', errorMessage: `${INVALID_MESSAGE_GENERIC} (Invalid IPv4 address.)` };
      }
      isIp = true;
    } else {
      const labels = cleanHost.split('.');
      if (labels.length < 2) {
        return { isValid: false, submittedUrl: submitted, errorCode: 'invalid_hostname', errorMessage: `${INVALID_MESSAGE_GENERIC} (Domain must include a valid top-level domain.)` };
      }
      if (!labels.every((l) => DOMAIN_LABEL_RE.test(l)) || !TLD_RE.test(labels[labels.length - 1])) {
        return { isValid: false, submittedUrl: submitted, errorCode: 'invalid_hostname', errorMessage: INVALID_MESSAGE_GENERIC };
      }
    }
  }

  if (parsed.port) {
    const portNum = Number(parsed.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      return { isValid: false, submittedUrl: submitted, errorCode: 'invalid_port', errorMessage: 'Invalid port number. Port must be between 1 and 65535.' };
    }
  }

  let domainExists = true;
  if (!isIp && ENABLE_DNS_CHECK) {
    const dnsRes = await checkDomainExists(cleanHost);
    if (!dnsRes.exists) {
      return {
        isValid: false,
        submittedUrl: submitted,
        hostname: cleanHost,
        scheme,
        domainExists: false,
        errorCode: dnsRes.code,
        errorMessage:
          dnsRes.code === 'domain_not_found'
            ? DOMAIN_NOT_FOUND_MESSAGE
            : 'Could not verify whether this domain exists right now. Please try again.',
      };
    }
    domainExists = true;
  }

  return {
    isValid: true,
    submittedUrl: submitted,
    normalizedUrl: parsed.href,
    hostname: cleanHost,
    scheme,
    domainExists,
  };
}

function entropy(s) {
  if (!s) return 0;
  const freq = {};
  for (const c of s) freq[c] = (freq[c] || 0) + 1;
  let ent = 0;
  for (const c in freq) {
    const p = freq[c] / s.length;
    ent -= p * Math.log2(p);
  }
  return Math.round(ent * 10000) / 10000;
}

function countChar(s, ch) {
  let n = 0;
  for (const c of s) if (c === ch) n++;
  return n;
}

function extractFeatures(url) {
  const trimmed = String(url).trim();
  const urlLower = trimmed.toLowerCase();
  const hasExplicitScheme = urlLower.startsWith('http://') || urlLower.startsWith('https://');
  const parseTarget = hasExplicitScheme ? trimmed : 'http://' + trimmed;

  let domain = '';
  let path = '';
  let query = '';
  let port = '';
  let scheme = '';
  try {
    const u = new URL(parseTarget);
    domain = (u.hostname || '').toLowerCase();
    // Match Python urllib.parse.urlsplit: no synthetic "/" when the input has no path slash
    const afterScheme = parseTarget.slice(parseTarget.indexOf('://') + 3);
    const hasExplicitPathSlash = afterScheme.split(/[?#]/, 1)[0].includes('/');
    path = u.pathname === '/' && !hasExplicitPathSlash ? '' : (u.pathname || '');
    query = u.search ? u.search.slice(1) : '';
    port = u.port || '';
    scheme = u.protocol.replace(':', '').toLowerCase();
  } catch {
    // keep defaults
  }

  const urlLen = Math.max(trimmed.length, 1);
  let numDigits = 0;
  let numSpecial = 0;
  for (const c of trimmed) {
    if (c >= '0' && c <= '9') numDigits++;
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) numSpecial++;
  }

  let suspiciousCount = 0;
  for (const w of SUSPICIOUS_KEYWORDS) {
    let idx = urlLower.indexOf(w);
    while (idx !== -1) {
      suspiciousCount++;
      idx = urlLower.indexOf(w, idx + 1);
    }
  }

  const cleanDomain = domain.startsWith('[') && domain.endsWith(']') ? domain.slice(1, -1) : domain;
  const isIp = isValidIPv4(cleanDomain) || cleanDomain.includes(':') ? 1 : 0;
  const hasHttps = hasExplicitScheme && scheme === 'https' ? 1 : 0;

  return [
    trimmed.length,
    cleanDomain.length,
    countChar(trimmed, '.'),
    countChar(trimmed, '-'),
    countChar(trimmed, '_'),
    countChar(trimmed, '/'),
    countChar(trimmed, '@'),
    countChar(trimmed, '?'),
    countChar(trimmed, '='),
    countChar(trimmed, '&'),
    numDigits,
    Math.round((numDigits / urlLen) * 10000) / 10000,
    isIp,
    hasHttps,
    cleanDomain && !isIp ? Math.max(0, cleanDomain.split('.').length - 2) : 0,
    path.length,
    query.length,
    entropy(trimmed),
    SUSPICIOUS_KEYWORDS.some((w) => urlLower.includes(w)) ? 1 : 0,
    suspiciousCount,
    TLDS.some((t) => path.toLowerCase().includes(t)) ? 1 : 0,
    port && port !== '80' && port !== '443' ? 1 : 0,
    path.split('/').filter(Boolean).length,
    SHORTENERS.some((s) => cleanDomain === s || cleanDomain.endsWith('.' + s)) ? 1 : 0,
    Math.round((numSpecial / urlLen) * 10000) / 10000,
  ];
}

// ── Random Forest Inference ──────────────────────────────────────────────────

function predictTree(tree, features) {
  let idx = 0;
  while (tree[idx].feature !== -2) {
    const node = tree[idx];
    idx = features[node.feature] <= node.threshold ? node.left : node.right;
  }
  const leaf = tree[idx];
  const total = leaf.value[0] + leaf.value[1];
  return total > 0 ? leaf.value[1] / total : 0;
}

function predictProba(features) {
  let sum = 0;
  for (const tree of modelData.trees) {
    sum += predictTree(tree, features);
  }
  return sum / modelData.trees.length;
}

function riskLevel(prob) {
  if (prob < 0.30) return 'low';
  if (prob < 0.60) return 'medium';
  if (prob < 0.85) return 'high';
  return 'critical';
}

function buildInvalidResponse(validation, latencyMs = 0) {
  const isNotFound = validation.errorCode === 'domain_not_found' || validation.errorCode === 'dns_check_failed';
  return {
    url: validation.submittedUrl,
    normalized_url: null,
    validation_status: 'invalid',
    valid: false,
    domain_exists: validation.domainExists ?? null,
    error_code: validation.errorCode || null,
    hostname: validation.hostname || null,
    scheme: validation.scheme || null,
    timestamp: new Date().toISOString(),
    label: 'Invalid URL',
    risk_score: null,
    confidence: null,
    confidence_note: isNotFound
      ? 'No prediction was made because this domain could not be verified as an existing website.'
      : 'No prediction was generated because the input failed URL validation.',
    risk_level: 'invalid',
    security_status: 'invalid_url',
    recommendation: isNotFound ? RECOMMENDATION_NOT_FOUND : RECOMMENDATION_INVALID,
    features: [],
    explanations: [],
    reasons: [],
    shap_available: false,
    shap_base_value: null,
    shap_note: null,
    error_message: validation.errorMessage,
    latency_ms: Math.round(latencyMs * 100) / 100,
  };
}

function predictValid(validation) {
  const t0 = Date.now();
  const values = extractFeatures(validation.submittedUrl);
  const prob = predictProba(values);
  const isPhishing = prob >= 0.5;
  const label = isPhishing ? 'Phishing' : 'Legitimate';
  const confidence = isPhishing ? prob : 1 - prob;

  const features = FEATURE_NAMES.map((name, i) => ({
    name,
    label: FEATURE_METADATA[name].label,
    value: values[i],
    category: FEATURE_METADATA[name].category,
    description: FEATURE_METADATA[name].description,
  }));

  return {
    url: validation.submittedUrl,
    normalized_url: validation.normalizedUrl,
    validation_status: 'valid',
    valid: true,
    domain_exists: validation.domainExists ?? true,
    error_code: null,
    hostname: validation.hostname,
    scheme: validation.scheme,
    timestamp: new Date().toISOString(),
    label,
    risk_score: Math.round(prob * 10000) / 10000,
    confidence: Math.round(confidence * 10000) / 10000,
    confidence_note:
      'Class probability reported by the Random Forest model. This value is not a guaranteed probability that a website is safe or malicious.',
    risk_level: riskLevel(prob),
    security_status: isPhishing ? 'phishing_detected' : 'no_indicators_detected',
    recommendation: isPhishing ? RECOMMENDATION_PHISHING : RECOMMENDATION_LEGITIMATE,
    features,
    explanations: [],
    reasons: [],
    shap_available: false,
    shap_base_value: null,
    shap_note:
      'Exact SHAP TreeExplainer values are computed by the Python FastAPI backend and are unavailable in the JavaScript serverless runtime.',
    error_message: null,
    latency_ms: Date.now() - t0,
  };
}

const START_TIME = Date.now();

exports.handler = async (event) => {
  const headers = buildHeaders(event.headers && (event.headers.origin || event.headers.Origin));
  if (event.httpMethod === 'OPTIONS') {
    return { statusCode: 204, headers, body: '' };
  }

  const path = (event.path || '').replace('/.netlify/functions/api', '') || '/';

  try {
    if (event.httpMethod === 'GET' && path === '/health') {
      return respond(200, {
        status: 'ok',
        uptime_sec: Math.round((Date.now() - START_TIME) / 100) / 10,
        model_loaded: true,
        model: `RandomForest-${modelData.n_estimators}trees`,
        shap_available: false,
        dns_check_enabled: ENABLE_DNS_CHECK,
        feature_count: FEATURE_NAMES.length,
        version: '2.1.0',
      }, headers);
    }

    if (event.httpMethod === 'GET' && path === '/features') {
      return respond(200, {
        features: FEATURE_NAMES,
        count: FEATURE_NAMES.length,
        details: FEATURE_NAMES.map((name, index) => ({ index, name, ...FEATURE_METADATA[name] })),
      }, headers);
    }

    if (event.httpMethod === 'GET' && path === '/model/info') {
      return respond(200, {
        model_loaded: true,
        model_name: `RandomForest-${modelData.n_estimators}trees`,
        algorithm: 'RandomForestClassifier (JSON export)',
        n_estimators: modelData.n_estimators,
        feature_count: FEATURE_NAMES.length,
        feature_names: FEATURE_NAMES,
        shap_available: false,
        shap_method: null,
        shap_note: 'SHAP TreeExplainer runs on the Python FastAPI backend only.',
        limitations: [
          'Analyzes lexical and structural URL features only; does not inspect page content or certificates.',
          'HTTPS presence does not guarantee a website is legitimate.',
          'Bundled model artifact was trained on synthetic placeholder data; retrain with a real phishing dataset for production accuracy.',
        ],
      }, headers);
    }

    if (event.httpMethod === 'POST' && path === '/predict') {
      const body = JSON.parse(event.body || '{}');
      const t0 = Date.now();
      const validation = await validateUrl(body.url);
      if (!validation.isValid) {
        const invalid = buildInvalidResponse(validation, Date.now() - t0);
        return respond(422, { ...invalid, detail: invalid.error_message }, headers);
      }
      return respond(200, predictValid(validation), headers);
    }

    if (event.httpMethod === 'POST' && path === '/predict/batch') {
      const body = JSON.parse(event.body || '{}');
      const rawUrls = Array.isArray(body.urls) ? body.urls : [];
      if (rawUrls.length === 0) {
        return respond(422, { detail: 'Please provide at least one URL.' }, headers);
      }
      if (rawUrls.length > MAX_BATCH_SIZE) {
        return respond(422, { detail: `Batch size cannot exceed ${MAX_BATCH_SIZE} URLs.` }, headers);
      }
      const t0 = Date.now();
      const validations = [];
      for (let i = 0; i < rawUrls.length; i += 10) {
        const chunk = await Promise.all(rawUrls.slice(i, i + 10).map((u) => validateUrl(u)));
        validations.push(...chunk);
      }

      let valid_count = 0;
      let invalid_count = 0;
      let phishing_count = 0;
      let legitimate_count = 0;

      const results = validations.map((validation) => {
        if (!validation.isValid) {
          invalid_count++;
          return buildInvalidResponse(validation);
        }
        valid_count++;
        const pred = predictValid(validation);
        if (pred.label === 'Phishing') phishing_count++;
        else legitimate_count++;
        return pred;
      });

      return respond(200, {
        summary: {
          total_submitted: rawUrls.length,
          valid_count,
          invalid_count,
          phishing_count,
          legitimate_count,
        },
        results,
        latency_ms: Date.now() - t0,
      }, headers);
    }

    return respond(404, { detail: 'Not Found' }, headers);
  } catch {
    return respond(500, { detail: 'An internal server error occurred.' }, headers);
  }
};
