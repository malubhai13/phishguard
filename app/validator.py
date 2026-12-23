"""
app/validator.py — Strict offline URL syntax validation and normalization.

Design guarantees:
- NEVER performs DNS resolution, socket connections, or HTTP requests.
- NEVER opens or visits submitted URLs (prevents SSRF and unintended traffic).
- Distinguishes syntactically invalid inputs from valid URLs (including raw IP URLs
  and URLs with '@' userinfo, which are legitimate syntax often abused in phishing).
- Preserves the original submitted URL without altering its meaning.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlsplit

from app.config import MAX_URL_LENGTH

ALLOWED_SCHEMES = {"http", "https"}

# Detects an explicit RFC 3986 scheme followed by ":" (excluding port-like "host:8080")
_SCHEME_PREFIX_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):")
# Valid DNS label: alphanumeric start/end, hyphens allowed in the middle, 1..63 chars
_DOMAIN_LABEL_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$")
# TLD must contain at least 2 ASCII letters or be punycode (xn--...)
_TLD_RE = re.compile(r"^(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9\-]{2,59})$")
# Whitespace or ASCII control characters anywhere in a URL
_CONTROL_OR_SPACE_RE = re.compile(r"[\s\x00-\x1f\x7f]")
# Looks like an IPv4 dotted-quad candidate (all digits and dots)
_IPV4_CANDIDATE_RE = re.compile(r"^\d+(?:\.\d+)+$")
# Looks like host:port without scheme (e.g., example.com:8080/path)
_HOST_PORT_RE = re.compile(r"^[^/\s:?#]+:\d+(?:[/?#]|$)")

INVALID_MESSAGE_GENERIC = (
    "The provided input is not a valid URL. Please enter a properly formatted URL."
)


@dataclass(frozen=True)
class ValidationResult:
    is_valid: bool
    submitted_url: str
    normalized_url: Optional[str] = None
    hostname: Optional[str] = None
    scheme: Optional[str] = None
    port: Optional[int] = None
    error_message: Optional[str] = None
    error_code: Optional[str] = None


def _is_valid_ip(host: str) -> bool:
    """Return True if host is a syntactically valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _validate_hostname(host: str) -> tuple[bool, Optional[str]]:
    """Validate hostname as either a valid IP literal or well-formed DNS domain."""
    if not host:
        return False, "Missing hostname."

    # Reject stray brackets or invalid length
    if len(host) > 253:
        return False, "Hostname exceeds maximum length of 253 characters."

    # Handle IPv6 (urlsplit strips surrounding square brackets from .hostname)
    if ":" in host:
        if _is_valid_ip(host):
            return True, None
        return False, "Malformed IPv6 address."

    # Reject leading/trailing dots or consecutive dots
    if host.startswith(".") or host.endswith(".") or ".." in host:
        return False, "Malformed domain name."

    # Purely numeric / dotted-quad candidate must be a valid IPv4 address
    if _IPV4_CANDIDATE_RE.match(host):
        if _is_valid_ip(host):
            return True, None
        return False, "Invalid IPv4 address."

    # Must have at least one dot (domain.tld) — rejects bare words like "hello123"
    labels = host.split(".")
    if len(labels) < 2:
        return False, "Domain must include a valid top-level domain (e.g., example.com)."

    # Validate each DNS label (support IDNA/punycode conversion cleanly)
    for label in labels:
        if not label:
            return False, "Malformed domain name."
        if not _DOMAIN_LABEL_RE.match(label):
            return False, "Hostname contains invalid label characters or formatting."

    # Validate TLD
    tld = labels[-1]
    if not _TLD_RE.match(tld):
        return False, "Domain top-level domain is invalid."

    return True, None


def _encode_idna_hostname(host: str) -> Optional[str]:
    """Safely convert internationalized domain names to ASCII punycode."""
    if ":" in host or _IPV4_CANDIDATE_RE.match(host):
        return host.lower()
    try:
        # Only encode non-ASCII hostnames
        if all(ord(c) < 128 for c in host):
            return host.lower()
        return host.encode("idna").decode("ascii").lower()
    except Exception:
        return None


def validate_url(raw_url: str, max_length: int = MAX_URL_LENGTH) -> ValidationResult:
    """
    Validate URL syntax and return structured parse metadata without network access.
    """
    if raw_url is None or not isinstance(raw_url, str):
        return ValidationResult(
            is_valid=False,
            submitted_url="",
            error_code="empty_input",
            error_message="URL input cannot be empty. Please enter a properly formatted URL.",
        )

    submitted = raw_url.strip()
    if not submitted:
        return ValidationResult(
            is_valid=False,
            submitted_url="",
            error_code="empty_input",
            error_message="URL input cannot be empty. Please enter a properly formatted URL.",
        )

    if len(submitted) > max_length:
        return ValidationResult(
            is_valid=False,
            submitted_url=submitted[:max_length],
            error_code="url_too_long",
            error_message=f"URL length cannot exceed {max_length} characters.",
        )

    if _CONTROL_OR_SPACE_RE.search(submitted):
        return ValidationResult(
            is_valid=False,
            submitted_url=submitted,
            error_code="invalid_whitespace",
            error_message=INVALID_MESSAGE_GENERIC,
        )

    # Reject explicit schemes other than http / https
    if "://" in submitted:
        scheme_raw = submitted.split("://", 1)[0].lower()
        if not scheme_raw or scheme_raw not in ALLOWED_SCHEMES:
            return ValidationResult(
                is_valid=False,
                submitted_url=submitted,
                error_code="unsupported_scheme",
                error_message="Unsupported URL scheme. Only HTTP and HTTPS URLs are supported.",
            )
        candidate = submitted
    else:
        scheme_match = _SCHEME_PREFIX_RE.match(submitted)
        if scheme_match and not _HOST_PORT_RE.match(submitted):
            return ValidationResult(
                is_valid=False,
                submitted_url=submitted,
                error_code="unsupported_scheme",
                error_message="Unsupported URL scheme. Only HTTP and HTTPS URLs are supported.",
            )
        # Reject protocol-relative URLs without explicit scheme like "//example.com"
        if submitted.startswith("//") or submitted.startswith("/"):
            return ValidationResult(
                is_valid=False,
                submitted_url=submitted,
                error_code="missing_scheme_or_host",
                error_message=INVALID_MESSAGE_GENERIC,
            )
        candidate = "http://" + submitted

    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return ValidationResult(
            is_valid=False,
            submitted_url=submitted,
            error_code="parse_error",
            error_message=INVALID_MESSAGE_GENERIC,
        )

    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        return ValidationResult(
            is_valid=False,
            submitted_url=submitted,
            error_code="unsupported_scheme",
            error_message="Unsupported URL scheme. Only HTTP and HTTPS URLs are supported.",
        )

    # Validate raw authority / port syntax strictly before reading parsed.port
    netloc = parsed.netloc
    if not netloc:
        return ValidationResult(
            is_valid=False,
            submitted_url=submitted,
            error_code="missing_hostname",
            error_message=INVALID_MESSAGE_GENERIC,
        )

    # Split off optional userinfo ("user:pass@host:port") using the LAST "@"
    host_port = netloc.rsplit("@", 1)[-1]
    if not host_port:
        return ValidationResult(
            is_valid=False,
            submitted_url=submitted,
            error_code="missing_hostname",
            error_message=INVALID_MESSAGE_GENERIC,
        )

    # Reject empty port like "example.com:" or multiple unbracketed colons
    if host_port.startswith("["):
        if "]" not in host_port:
            return ValidationResult(
                is_valid=False,
                submitted_url=submitted,
                error_code="invalid_ipv6",
                error_message="Malformed IPv6 hostname.",
            )
        after_bracket = host_port.split("]", 1)[1]
        if after_bracket and (not after_bracket.startswith(":") or not after_bracket[1:].isdigit()):
            return ValidationResult(
                is_valid=False,
                submitted_url=submitted,
                error_code="invalid_port",
                error_message="Invalid port format. Port must be a number between 1 and 65535.",
            )
    elif ":" in host_port:
        _, port_str = host_port.rsplit(":", 1)
        if not port_str.isdigit():
            return ValidationResult(
                is_valid=False,
                submitted_url=submitted,
                error_code="invalid_port",
                error_message="Invalid port format. Port must be a number between 1 and 65535.",
            )

    try:
        port = parsed.port
    except ValueError:
        return ValidationResult(
            is_valid=False,
            submitted_url=submitted,
            error_code="invalid_port",
            error_message="Invalid port number. Port must be between 1 and 65535.",
        )

    if port is not None and not (1 <= port <= 65535):
        return ValidationResult(
            is_valid=False,
            submitted_url=submitted,
            error_code="invalid_port",
            error_message="Invalid port number. Port must be between 1 and 65535.",
        )

    raw_hostname = parsed.hostname or ""
    ascii_hostname = _encode_idna_hostname(raw_hostname)
    if not ascii_hostname:
        return ValidationResult(
            is_valid=False,
            submitted_url=submitted,
            error_code="invalid_hostname",
            error_message=INVALID_MESSAGE_GENERIC,
        )

    host_ok, host_err = _validate_hostname(ascii_hostname)
    if not host_ok:
        return ValidationResult(
            is_valid=False,
            submitted_url=submitted,
            error_code="invalid_hostname",
            error_message=INVALID_MESSAGE_GENERIC if not host_err else f"{INVALID_MESSAGE_GENERIC} ({host_err})",
        )

    # Preserve original meaning; only normalize scheme/hostname casing for parsed form
    normalized_authority = netloc.rsplit("@", 1)
    if len(normalized_authority) == 2:
        userinfo_part, hp_part = normalized_authority
        norm_netloc = f"{userinfo_part}@{hp_part.lower()}"
    else:
        norm_netloc = netloc.lower()

    normalized_url = f"{scheme}://{norm_netloc}{parsed.path}"
    if parsed.query:
        normalized_url += f"?{parsed.query}"
    if parsed.fragment:
        normalized_url += f"#{parsed.fragment}"

    return ValidationResult(
        is_valid=True,
        submitted_url=submitted,
        normalized_url=normalized_url,
        hostname=ascii_hostname,
        scheme=scheme,
        port=port,
    )
