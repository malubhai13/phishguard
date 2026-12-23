"""
app/validator.py — URL syntax validation + safe DNS-only domain existence verification.

Security guarantees:
- NEVER makes HTTP/HTTPS requests to submitted URLs (no page fetch, no redirects, no SSRF).
- DNS check queries A/AAAA records ONLY to confirm the domain actually exists before
  running the ML model (so non-existent domains like "http.url.com" are rejected).
- Preserves the original submitted URL without altering its meaning.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlsplit

from app.config import DNS_TIMEOUT_SEC, ENABLE_DNS_CHECK, MAX_URL_LENGTH

ALLOWED_SCHEMES = {"http", "https"}

_SCHEME_PREFIX_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):")
_DOMAIN_LABEL_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$")
_TLD_RE = re.compile(r"^(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9\-]{2,59})$")
_CONTROL_OR_SPACE_RE = re.compile(r"[\s\x00-\x1f\x7f]")
_IPV4_CANDIDATE_RE = re.compile(r"^\d+(?:\.\d+)+$")
_HOST_PORT_RE = re.compile(r"^[^/\s:?#]+:\d+(?:[/?#]|$)")

INVALID_MESSAGE_GENERIC = (
    "The provided input is not a valid URL. Please enter a properly formatted URL."
)
DOMAIN_NOT_FOUND_MESSAGE = (
    "We couldn't find a website at this domain. The phishing check was skipped."
)


@dataclass(frozen=True)
class ValidationResult:
    is_valid: bool
    submitted_url: str
    normalized_url: Optional[str] = None
    hostname: Optional[str] = None
    scheme: Optional[str] = None
    port: Optional[int] = None
    is_ip: bool = False
    domain_exists: Optional[bool] = None
    error_message: Optional[str] = None
    error_code: Optional[str] = None


def _is_valid_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _validate_hostname(host: str) -> tuple[bool, bool, Optional[str]]:
    """Return (is_valid, is_ip, error_message)."""
    if not host:
        return False, False, "Missing hostname."

    if len(host) > 253:
        return False, False, "Hostname exceeds maximum length of 253 characters."

    if ":" in host:
        if _is_valid_ip(host):
            return True, True, None
        return False, False, "Malformed IPv6 address."

    if host.startswith(".") or host.endswith(".") or ".." in host:
        return False, False, "Malformed domain name."

    if _IPV4_CANDIDATE_RE.match(host):
        if _is_valid_ip(host):
            return True, True, None
        return False, False, "Invalid IPv4 address."

    labels = host.split(".")
    if len(labels) < 2:
        return False, False, "Domain must include a valid top-level domain (e.g., example.com)."

    for label in labels:
        if not label or not _DOMAIN_LABEL_RE.match(label):
            return False, False, "Hostname contains invalid label characters or formatting."

    if not _TLD_RE.match(labels[-1]):
        return False, False, "Domain top-level domain is invalid."

    return True, False, None


def _encode_idna_hostname(host: str) -> Optional[str]:
    if ":" in host or _IPV4_CANDIDATE_RE.match(host):
        return host.lower()
    try:
        if all(ord(c) < 128 for c in host):
            return host.lower()
        return host.encode("idna").decode("ascii").lower()
    except Exception:
        return None


def check_domain_exists(hostname: str, timeout: float = DNS_TIMEOUT_SEC) -> tuple[bool, str]:
    """
    Perform a DNS-only A/AAAA lookup to verify whether a domain exists.
    Never opens TCP/HTTP connections to the target host.

    Returns (exists, reason_code):
      - (True, "resolved")
      - (False, "domain_not_found")
      - (False, "dns_check_failed")
    """
    try:
        import dns.resolver  # type: ignore

        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        resolver.timeout = timeout

        for record_type in ("A", "AAAA"):
            try:
                answers = resolver.resolve(hostname, record_type, raise_on_no_answer=False)
                if answers.rrset is not None and len(answers.rrset) > 0:
                    return True, "resolved"
            except (dns.resolver.NXDOMAIN,):
                return False, "domain_not_found"
            except (dns.resolver.NoAnswer, dns.resolver.YXDOMAIN):
                continue
            except (dns.resolver.LifetimeTimeout, dns.resolver.NoNameservers):
                return False, "dns_check_failed"
            except Exception:
                continue

        return False, "domain_not_found"
    except ImportError:
        # Fallback to stdlib DNS lookup (still no HTTP connection)
        try:
            infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
            return (len(infos) > 0, "resolved" if infos else "domain_not_found")
        except socket.gaierror:
            return False, "domain_not_found"
        except Exception:
            return False, "dns_check_failed"


def validate_url(
    raw_url: str,
    max_length: int = MAX_URL_LENGTH,
    verify_dns: Optional[bool] = None,
) -> ValidationResult:
    """
    Validate URL syntax and (unless disabled) verify domain existence via DNS-only lookup.
    """
    should_check_dns = ENABLE_DNS_CHECK if verify_dns is None else verify_dns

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

    netloc = parsed.netloc
    if not netloc:
        return ValidationResult(
            is_valid=False,
            submitted_url=submitted,
            error_code="missing_hostname",
            error_message=INVALID_MESSAGE_GENERIC,
        )

    host_port = netloc.rsplit("@", 1)[-1]
    if not host_port:
        return ValidationResult(
            is_valid=False,
            submitted_url=submitted,
            error_code="missing_hostname",
            error_message=INVALID_MESSAGE_GENERIC,
        )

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

    host_ok, is_ip, host_err = _validate_hostname(ascii_hostname)
    if not host_ok:
        return ValidationResult(
            is_valid=False,
            submitted_url=submitted,
            error_code="invalid_hostname",
            error_message=INVALID_MESSAGE_GENERIC if not host_err else f"{INVALID_MESSAGE_GENERIC} ({host_err})",
        )

    domain_exists: Optional[bool] = None
    if is_ip:
        domain_exists = True
    elif should_check_dns:
        exists, code = check_domain_exists(ascii_hostname)
        if not exists:
            msg = (
                DOMAIN_NOT_FOUND_MESSAGE
                if code == "domain_not_found"
                else "Could not verify whether this domain exists right now. Please try again."
            )
            return ValidationResult(
                is_valid=False,
                submitted_url=submitted,
                hostname=ascii_hostname,
                scheme=scheme,
                port=port,
                is_ip=False,
                domain_exists=False,
                error_code=code,
                error_message=msg,
            )
        domain_exists = True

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
        is_ip=is_ip,
        domain_exists=domain_exists,
    )
