"""PII stripping must be thorough, length-preserving and fast."""

from __future__ import annotations

import time

from src.pii import (
    redact_text,
    sanitize_headers,
    sanitize_json,
    sanitize_request,
)


def test_email_and_ssn_are_redacted_and_length_preserved():
    text = "contact rohan.batra@example.com or 123-45-6789 today"
    redacted = redact_text(text)
    assert "example.com" not in redacted
    assert "123-45-6789" not in redacted
    assert len(redacted) == len(text)


def test_jwt_and_bearer_tokens_are_redacted():
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"
    redacted = redact_text(f"Authorization: Bearer {token}")
    assert token not in redacted


def test_sensitive_json_keys_are_replaced_but_structure_survives():
    payload = {
        "email": "a@b.com",
        "password": "hunter2",
        "profile": {"ssn": "123-45-6789", "age": 34, "active": True, "tags": ["x", "y"]},
    }
    sanitized = sanitize_json(payload)
    assert sanitized["email"] != "a@b.com"
    assert sanitized["password"] != "hunter2"
    assert sanitized["profile"]["ssn"] != "123-45-6789"
    assert sanitized["profile"]["age"] == 34
    assert sanitized["profile"]["active"] is True
    assert sanitized["profile"]["tags"] == ["x", "y"]
    assert len(sanitized["password"]) == len("hunter2")


def test_sensitive_headers_are_blanked_length_preserving():
    headers = {"Authorization": "Bearer abcdef", "X-Api-Key": "secret-key", "Accept": "application/json"}
    sanitized = sanitize_headers(headers)
    assert sanitized["Authorization"] == "x" * len("Bearer abcdef")
    assert sanitized["X-Api-Key"] == "x" * len("secret-key")
    assert sanitized["Accept"] == "application/json"


def test_sanitize_request_truncates_huge_bodies():
    request = {"method": "POST", "path": "/x", "body": {"note": "D" * 200_000}}
    sanitized = sanitize_request(request)
    assert "chars>" in sanitized["body"]["note"]
    assert len(sanitized["body"]["note"]) < 1_000


def test_large_payload_redaction_is_fast():
    # Regression test: unbounded regexes used to backtrack catastrophically on
    # large single-token strings.
    payload = "D" * 300_000
    started = time.perf_counter()
    result = redact_text(payload)
    elapsed = time.perf_counter() - started
    assert len(result) == len(payload)
    assert elapsed < 1.0
