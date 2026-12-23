"""
app/features.py — URL feature extraction (exact 25-feature contract).

Preserves the exact feature names, order, and semantics expected by
model/phishing_model.pkl and model/model.json.
"""

from __future__ import annotations

import ipaddress
import math
from typing import Dict, List
from urllib.parse import urlsplit

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "update", "account", "banking",
    "confirm", "password", "credential", "signin", "webscr",
    "ebayisapi", "paypal",
]

SHORTENERS = [
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly",
    "is.gd", "buff.ly", "adf.ly", "bit.do", "mcaf.ee",
]

TLDS = [".com", ".net", ".org", ".info", ".biz", ".co", ".us", ".uk"]

FEATURE_NAMES: List[str] = [
    "url_length", "domain_length", "num_dots", "num_hyphens",
    "num_underscores", "num_slashes", "num_at_signs", "num_question_marks",
    "num_equals", "num_ampersands", "num_digits", "digit_ratio",
    "has_ip_address", "has_https", "num_subdomains", "path_length",
    "query_length", "entropy", "has_suspicious_keywords",
    "suspicious_keyword_count", "tld_in_path", "has_port",
    "url_depth", "is_shortened", "special_char_ratio",
]

FEATURE_METADATA: Dict[str, Dict[str, str]] = {
    "url_length": {
        "label": "URL Length",
        "category": "Structure",
        "description": "Total number of characters in the URL string.",
    },
    "domain_length": {
        "label": "Domain Length",
        "category": "Domain",
        "description": "Character length of the extracted hostname.",
    },
    "num_dots": {
        "label": "Dot Count",
        "category": "Characters",
        "description": "Total number of period (.) characters in the URL.",
    },
    "num_hyphens": {
        "label": "Hyphen Count",
        "category": "Characters",
        "description": "Total number of hyphen (-) characters in the URL.",
    },
    "num_underscores": {
        "label": "Underscore Count",
        "category": "Characters",
        "description": "Total number of underscore (_) characters in the URL.",
    },
    "num_slashes": {
        "label": "Slash Count",
        "category": "Structure",
        "description": "Total number of forward slash (/) characters in the URL.",
    },
    "num_at_signs": {
        "label": "@ Symbol Count",
        "category": "Characters",
        "description": "Number of '@' symbols, which can be used to obscure the true host.",
    },
    "num_question_marks": {
        "label": "Question Mark Count",
        "category": "Characters",
        "description": "Number of '?' characters introducing query strings.",
    },
    "num_equals": {
        "label": "Equals Sign Count",
        "category": "Characters",
        "description": "Number of '=' characters used in query parameters.",
    },
    "num_ampersands": {
        "label": "Ampersand Count",
        "category": "Characters",
        "description": "Number of '&' characters separating query parameters.",
    },
    "num_digits": {
        "label": "Digit Count",
        "category": "Characters",
        "description": "Total count of numeric digits (0-9) in the URL.",
    },
    "digit_ratio": {
        "label": "Digit Ratio",
        "category": "Lexical",
        "description": "Proportion of numeric characters relative to total URL length.",
    },
    "has_ip_address": {
        "label": "IP Address Host",
        "category": "Domain",
        "description": "Indicates whether the hostname is a raw IP address instead of a domain name.",
    },
    "has_https": {
        "label": "HTTPS Scheme",
        "category": "Domain",
        "description": "Indicates whether the URL explicitly uses the HTTPS scheme (not a guarantee of safety).",
    },
    "num_subdomains": {
        "label": "Subdomain Count",
        "category": "Domain",
        "description": "Estimated count of subdomains before the base domain name.",
    },
    "path_length": {
        "label": "Path Length",
        "category": "Structure",
        "description": "Character length of the URL path component.",
    },
    "query_length": {
        "label": "Query Length",
        "category": "Structure",
        "description": "Character length of the URL query string component.",
    },
    "entropy": {
        "label": "Shannon Entropy",
        "category": "Lexical",
        "description": "Measures character randomness across the URL string.",
    },
    "has_suspicious_keywords": {
        "label": "Suspicious Keyword Flag",
        "category": "Keywords",
        "description": "Whether the URL contains any of the model's 13 tracked security/brand keywords.",
    },
    "suspicious_keyword_count": {
        "label": "Suspicious Keyword Count",
        "category": "Keywords",
        "description": "Total occurrences of tracked keywords (e.g., login, verify, secure, paypal).",
    },
    "tld_in_path": {
        "label": "TLD in Path",
        "category": "Keywords",
        "description": "Whether a common TLD (e.g., .com, .net, .org) appears inside the URL path.",
    },
    "has_port": {
        "label": "Non-Standard Port",
        "category": "Domain",
        "description": "Indicates whether an explicit port other than 80 or 443 is present.",
    },
    "url_depth": {
        "label": "Path Depth",
        "category": "Structure",
        "description": "Number of non-empty path segments separated by '/'.",
    },
    "is_shortened": {
        "label": "Known URL Shortener",
        "category": "Domain",
        "description": "Whether the hostname matches a known URL shortening service domain.",
    },
    "special_char_ratio": {
        "label": "Special Character Ratio",
        "category": "Lexical",
        "description": "Proportion of non-alphanumeric characters relative to total URL length.",
    },
}

REASON_MAP: Dict[str, str] = {
    "url_length": "Length of the complete URL string.",
    "domain_length": "Length of the extracted hostname.",
    "num_dots": "Number of dot (.) separators in the URL.",
    "num_hyphens": "Number of hyphen (-) characters in the URL.",
    "num_underscores": "Number of underscore (_) characters in the URL.",
    "num_slashes": "Number of forward slash (/) characters in the URL.",
    "num_at_signs": "Presence/count of '@' symbols, which can obscure the destination host.",
    "num_question_marks": "Number of '?' query markers in the URL.",
    "num_equals": "Number of '=' parameter assignment characters in the URL.",
    "num_ampersands": "Number of '&' query parameter separators in the URL.",
    "num_digits": "Total number of numeric digits in the URL.",
    "digit_ratio": "Share of numeric digits relative to total URL length.",
    "has_ip_address": "Whether the host uses a raw IP address instead of a domain name.",
    "has_https": "Whether the URL uses HTTPS. HTTPS alone does not guarantee a site is safe.",
    "num_subdomains": "Number of subdomain levels preceding the base domain.",
    "path_length": "Length of the URL path segment.",
    "query_length": "Length of the URL query string.",
    "entropy": "Shannon entropy measuring character randomness in the URL.",
    "has_suspicious_keywords": "Indicates presence of tracked keywords (e.g., login, verify, secure, paypal).",
    "suspicious_keyword_count": "Total occurrences of tracked keywords in the URL.",
    "tld_in_path": "Indicates whether a common domain extension appears in the URL path.",
    "has_port": "Indicates presence of a non-standard port (other than 80 or 443).",
    "url_depth": "Number of folder/segment levels in the URL path.",
    "is_shortened": "Indicates whether the domain belongs to a known URL shortener.",
    "special_char_ratio": "Share of non-alphanumeric characters relative to total URL length.",
}


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    length = len(s)
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def _is_ip_literal(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def extract(url: str) -> List[float]:
    """Return exactly 25 numeric features for a URL in the model's expected order."""
    url = str(url).strip()
    url_lower = url.lower()

    has_explicit_scheme = url_lower.startswith(("http://", "https://"))
    parse_target = url if has_explicit_scheme else "http://" + url

    try:
        parsed = urlsplit(parse_target)
        domain = (parsed.hostname or "").lower()
        path = parsed.path or ""
        query = parsed.query or ""
        scheme = (parsed.scheme or "").lower()
        port = parsed.port
    except Exception:
        domain = path = query = scheme = ""
        port = None

    url_len = max(len(url), 1)
    num_digits = sum(c.isdigit() for c in url)
    num_special = sum(not c.isalnum() for c in url)
    is_ip = 1 if _is_ip_literal(domain) else 0
    has_https = 1 if (has_explicit_scheme and scheme == "https") else 0

    return [
        len(url),                                                              # 1. url_length
        len(domain),                                                           # 2. domain_length
        url.count("."),                                                        # 3. num_dots
        url.count("-"),                                                        # 4. num_hyphens
        url.count("_"),                                                        # 5. num_underscores
        url.count("/"),                                                        # 6. num_slashes
        url.count("@"),                                                        # 7. num_at_signs
        url.count("?"),                                                        # 8. num_question_marks
        url.count("="),                                                        # 9. num_equals
        url.count("&"),                                                        # 10. num_ampersands
        num_digits,                                                            # 11. num_digits
        round(num_digits / url_len, 4),                                        # 12. digit_ratio
        is_ip,                                                                 # 13. has_ip_address
        has_https,                                                             # 14. has_https
        max(0, domain.count(".") - 1) if (domain and not is_ip) else 0,        # 15. num_subdomains
        len(path),                                                             # 16. path_length
        len(query),                                                            # 17. query_length
        round(_entropy(url), 4),                                               # 18. entropy
        1 if any(w in url_lower for w in SUSPICIOUS_KEYWORDS) else 0,          # 19. has_suspicious_keywords
        sum(url_lower.count(w) for w in SUSPICIOUS_KEYWORDS),                  # 20. suspicious_keyword_count
        1 if any(tld in path.lower() for tld in TLDS) else 0,                  # 21. tld_in_path
        1 if (port is not None and port not in (80, 443)) else 0,              # 22. has_port
        len([p for p in path.split("/") if p]),                                # 23. url_depth
        1 if any(domain == s or domain.endswith("." + s) for s in SHORTENERS) else 0,  # 24. is_shortened
        round(num_special / url_len, 4),                                       # 25. special_char_ratio
    ]


def extract_dict(url: str) -> Dict[str, float]:
    """Return a dict mapping each FEATURE_NAME to its extracted value."""
    return dict(zip(FEATURE_NAMES, extract(url)))


def extract_detailed(url: str) -> tuple[List[float], List[Dict[str, object]]]:
    """Return both the ordered 25-feature vector and structured UI metadata rows."""
    values = extract(url)
    details = []
    for name, value in zip(FEATURE_NAMES, values):
        meta = FEATURE_METADATA[name]
        details.append(
            {
                "name": name,
                "label": meta["label"],
                "value": value,
                "category": meta["category"],
                "description": meta["description"],
            }
        )
    return values, details


def get_feature_catalog() -> List[Dict[str, object]]:
    """Return ordered metadata for all 25 model features."""
    return [
        {
            "index": idx,
            "name": name,
            "label": FEATURE_METADATA[name]["label"],
            "category": FEATURE_METADATA[name]["category"],
            "description": FEATURE_METADATA[name]["description"],
        }
        for idx, name in enumerate(FEATURE_NAMES)
    ]
