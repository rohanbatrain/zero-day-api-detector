"""PII stripping and sanitization.

Privacy rule for this project (report S5.3, PPT S7): sensitive *values* never
leave this module. Only structural properties (type, length, counts) are
retained, which is all the feature extractor needs.

Redaction is length-preserving so that structural features (e.g. maximum
string length, body byte size) stay stable whether computed on raw or
sanitized data — but the actual content is irrecoverable.
"""

from __future__ import annotations

import re
from typing import Any

SENSITIVE_KEY_MARKERS = (
    "password",
    "passwd",
    "pass",
    "secret",
    "token",
    "api_key",
    "apikey",
    "api-key",
    "auth",
    "credential",
    "session",
    "cookie",
    "ssn",
    "social_security",
    "social-security",
    "credit",
    "card",
    "cvv",
    "cvc",
    "iban",
    "account_number",
    "bank",
    "routing",
    "pin",
    "otp",
    "mfa",
    "email",
    "e-mail",
    "phone",
    "mobile",
    "address",
    "dob",
    "birth",
    "passport",
    "license",
    "licence",
    "national_id",
    "tax_id",
    "aadhaar",
    "pan",
    "medical",
    "patient",
    "diagnosis",
    "prescription",
    "insurance",
    "salary",
    "income",
)

# Header values that are stripped entirely before any feature is computed.
SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-csrf-token",
    "x-xsrf-token",
}

# All patterns are bounded (no unbounded quantifiers) and/or guarded by cheap
# substring pre-checks, to avoid catastrophic backtracking on large payloads
# (see tests::test_pii::test_large_payload_is_fast).
_EMAIL_RE = re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+")
_SSN_RE = re.compile(r"\d{3}-\d{2}-\d{4}")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,1024}\.[A-Za-z0-9_-]{8,1024}\.[A-Za-z0-9_-]{0,1024}")
_BEARER_RE = re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{1,2048}")
_PHONE_RE = re.compile(r"\+?\d[\d\s().-]{7,30}\d")
_HEX_SECRET_RE = re.compile(r"[a-fA-F0-9]{32,}")
_DIGIT_RUN_RE = re.compile(r"\d[\d -]{11,18}\d")

# Upper bound on the text scanned by pattern redaction; the remainder is
# blanked outright. Redaction is length-preserving, so structural features are
# unaffected.
MAX_REDACT_LENGTH = 65_536


def _luhn_valid(digits: str) -> bool:
    stripped = [int(c) for c in digits if c.isdigit()]
    if len(stripped) < 13 or len(stripped) > 19:
        return False
    checksum = 0
    parity = len(stripped) % 2
    for index, digit in enumerate(stripped):
        value = digit
        if index % 2 == parity:
            value *= 2
            if value > 9:
                value -= 9
        checksum += value
    return checksum % 10 == 0


def redact_text(value: str) -> str:
    """Length-preserving redaction of PII patterns inside a free-text value."""
    if not value:
        return value
    if len(value) > MAX_REDACT_LENGTH:
        head, tail_length = value[:MAX_REDACT_LENGTH], len(value) - MAX_REDACT_LENGTH
        return redact_text(head) + "x" * tail_length

    def _blank(match: re.Match[str]) -> str:
        return "x" * len(match.group(0))

    redacted = value
    if "@" in redacted and "." in redacted:
        redacted = _EMAIL_RE.sub(_blank, redacted)
    if "-" in redacted:
        redacted = _SSN_RE.sub(_blank, redacted)
    if "eyJ" in redacted:
        redacted = _JWT_RE.sub(_blank, redacted)
    lowered = redacted.lower()
    if "bearer" in lowered:
        redacted = _BEARER_RE.sub(_blank, redacted)
    redacted = _HEX_SECRET_RE.sub(_blank, redacted)
    if any(ch.isdigit() for ch in redacted):
        redacted = _PHONE_RE.sub(_blank, redacted)
        for match in list(_DIGIT_RUN_RE.finditer(redacted)):
            if _luhn_valid(match.group(0)):
                start, end = match.span()
                redacted = redacted[:start] + "x" * (end - start) + redacted[end:]
    return redacted


def _is_sensitive_key(key: str) -> bool:
    normalized = str(key).strip().lower().replace("-", "_")
    return any(marker in normalized for marker in SENSITIVE_KEY_MARKERS)


def _placeholder_for(value: Any) -> Any:
    """Replace a sensitive value, preserving its type and length class."""
    if isinstance(value, str):
        return "x" * len(value)
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return 0
    if value is None:
        return None
    if isinstance(value, list):
        return [_placeholder_for(item) for item in value]
    if isinstance(value, dict):
        return {key: _placeholder_for(item) for key, item in value.items()}
    return "x"


def sanitize_json(obj: Any, parent_sensitive: bool = False) -> Any:
    """Recursively sanitize a decoded JSON structure.

    * values under sensitive keys are replaced with type/length-preserving
      placeholders;
    * free-text strings are scanned for embedded PII patterns;
    * structure, types, counts and lengths are preserved.
    """
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for key, value in obj.items():
            if _is_sensitive_key(str(key)):
                cleaned[str(key)] = _placeholder_for(value)
            else:
                cleaned[str(key)] = sanitize_json(value, parent_sensitive=parent_sensitive)
        return cleaned
    if isinstance(obj, list):
        return [sanitize_json(item, parent_sensitive=parent_sensitive) for item in obj]
    if isinstance(obj, str):
        if parent_sensitive:
            return "x" * len(obj)
        return redact_text(obj)
    return obj


def sanitize_headers(headers: dict[str, str] | None) -> dict[str, str]:
    """Return headers with sensitive values length-preservingly blanked."""
    cleaned: dict[str, str] = {}
    for key, value in (headers or {}).items():
        name = str(key)
        text = "" if value is None else str(value)
        if name.strip().lower() in SENSITIVE_HEADERS or _is_sensitive_key(name):
            cleaned[name] = "x" * len(text)
        else:
            cleaned[name] = redact_text(text)
    return cleaned


def _truncate_large_strings(value: Any, limit: int = 512) -> Any:
    if isinstance(value, str):
        if len(value) > limit:
            return f"{value[:limit]}...<{len(value)} chars>"
        return value
    if isinstance(value, list):
        return [_truncate_large_strings(item, limit) for item in value[:50]]
    if isinstance(value, dict):
        return {key: _truncate_large_strings(item, limit) for key, item in list(value.items())[:50]}
    return value


def sanitize_request(request: dict[str, Any]) -> dict[str, Any]:
    """Sanitize a serialized request dict for logging / alert payloads."""
    sanitized = dict(request)
    if "headers" in sanitized:
        sanitized["headers"] = sanitize_headers(sanitized.get("headers"))
    if "body" in sanitized:
        body = sanitized["body"]
        if isinstance(body, (dict, list)):
            sanitized["body"] = sanitize_json(body)
        elif isinstance(body, str):
            sanitized["body"] = redact_text(body)
        elif isinstance(body, (bytes, bytearray)):
            sanitized["body"] = f"<{len(body)} bytes>"
    if "query" in sanitized and isinstance(sanitized["query"], dict):
        sanitized["query"] = {
            key: ("x" * len(str(value)) if _is_sensitive_key(str(key)) else redact_text(str(value)))
            for key, value in sanitized["query"].items()
        }
    if "body" in sanitized:
        sanitized["body"] = _truncate_large_strings(sanitized["body"])
    return sanitized
