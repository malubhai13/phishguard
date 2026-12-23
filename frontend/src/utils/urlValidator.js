/**
 * Client-side mirror of app/validator.py for instant UX feedback.
 * Backend remains the single source of truth; no network/DNS checks ever run.
 */

const MAX_URL_LENGTH = 2048;
const SCHEME_PREFIX_RE = /^([a-zA-Z][a-zA-Z0-9+.\-]*):/;
const HOST_PORT_RE = /^[^/\s:?#]+:\d+(?:[/?#]|$)/;
const CONTROL_OR_SPACE_RE = /[\s\x00-\x1f\x7f]/;
const IPV4_CANDIDATE_RE = /^\d+(?:\.\d+)+$/;
const DOMAIN_LABEL_RE = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/;
const TLD_RE = /^(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]{2,59})$/;

export const INVALID_URL_MESSAGE =
  'The provided input is not a valid URL. Please enter a properly formatted URL.';
export const INVALID_RECOMMENDATION =
  'Invalid URL. Please enter a properly formatted URL.';

function isValidIPv4(host) {
  const parts = host.split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

export function validateUrlClient(raw) {
  if (typeof raw !== 'string') {
    return { valid: false, submitted: '', error: 'URL input cannot be empty. Please enter a properly formatted URL.' };
  }
  const submitted = raw.trim();
  if (!submitted) {
    return { valid: false, submitted: '', error: 'URL input cannot be empty. Please enter a properly formatted URL.' };
  }
  if (submitted.length > MAX_URL_LENGTH) {
    return { valid: false, submitted, error: `URL length cannot exceed ${MAX_URL_LENGTH} characters.` };
  }
  if (CONTROL_OR_SPACE_RE.test(submitted)) {
    return { valid: false, submitted, error: INVALID_URL_MESSAGE };
  }

  let candidate = submitted;
  if (submitted.includes('://')) {
    const schemeRaw = submitted.split('://', 1)[0].toLowerCase();
    if (schemeRaw !== 'http' && schemeRaw !== 'https') {
      return { valid: false, submitted, error: 'Unsupported URL scheme. Only HTTP and HTTPS URLs are supported.' };
    }
  } else {
    if (SCHEME_PREFIX_RE.test(submitted) && !HOST_PORT_RE.test(submitted)) {
      return { valid: false, submitted, error: 'Unsupported URL scheme. Only HTTP and HTTPS URLs are supported.' };
    }
    if (submitted.startsWith('//') || submitted.startsWith('/')) {
      return { valid: false, submitted, error: INVALID_URL_MESSAGE };
    }
    candidate = 'http://' + submitted;
  }

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return { valid: false, submitted, error: INVALID_URL_MESSAGE };
  }

  const scheme = parsed.protocol.replace(':', '').toLowerCase();
  if (scheme !== 'http' && scheme !== 'https') {
    return { valid: false, submitted, error: 'Unsupported URL scheme. Only HTTP and HTTPS URLs are supported.' };
  }

  const rawHost = (parsed.hostname || '').toLowerCase();
  if (!rawHost || rawHost.length > 253) {
    return { valid: false, submitted, error: INVALID_URL_MESSAGE };
  }

  const isBracketedIpv6 = rawHost.startsWith('[') && rawHost.endsWith(']');
  const cleanHost = isBracketedIpv6 ? rawHost.slice(1, -1) : rawHost;

  if (!isBracketedIpv6) {
    if (cleanHost.startsWith('.') || cleanHost.endsWith('.') || cleanHost.includes('..')) {
      return { valid: false, submitted, error: INVALID_URL_MESSAGE };
    }
    if (IPV4_CANDIDATE_RE.test(cleanHost)) {
      if (!isValidIPv4(cleanHost)) {
        return { valid: false, submitted, error: `${INVALID_URL_MESSAGE} (Invalid IPv4 address.)` };
      }
    } else {
      const labels = cleanHost.split('.');
      if (labels.length < 2 || !labels.every((l) => DOMAIN_LABEL_RE.test(l)) || !TLD_RE.test(labels[labels.length - 1])) {
        return { valid: false, submitted, error: INVALID_URL_MESSAGE };
      }
    }
  }

  if (parsed.port) {
    const portNum = Number(parsed.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      return { valid: false, submitted, error: 'Invalid port number. Port must be between 1 and 65535.' };
    }
  }

  return {
    valid: true,
    submitted,
    hostname: cleanHost,
    scheme,
    normalizedUrl: parsed.href,
  };
}

export function buildLocalInvalidResult(raw, errorMessage) {
  return {
    url: typeof raw === 'string' ? raw.trim() : '',
    normalized_url: null,
    validation_status: 'invalid',
    valid: false,
    hostname: null,
    scheme: null,
    timestamp: new Date().toISOString(),
    label: 'Invalid URL',
    risk_score: null,
    confidence: null,
    confidence_note: 'No prediction was generated because the input failed URL validation.',
    risk_level: 'invalid',
    security_status: 'invalid_url',
    recommendation: INVALID_RECOMMENDATION,
    features: [],
    explanations: [],
    reasons: [],
    shap_available: false,
    shap_base_value: null,
    shap_note: null,
    error_message: errorMessage || INVALID_URL_MESSAGE,
    latency_ms: 0,
  };
}
