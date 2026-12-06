"""HTTP request parsing.

Two entry points:

* `from_payload` — used by the /score endpoint and the offline dataset; the
  request arrives as a JSON dict.
* `parse_raw_http` — used by the mirror sink (service/mirror.py) and the
  Kafka consumer; the request arrives as raw HTTP/1.1 bytes (as mirrored by
  Envoy/NGINX).

Both produce the same `ParsedRequest` so everything downstream is agnostic to
the ingestion path.
"""

from __future__ import annotations

import contextlib
import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from .utils import parse_timestamp

JSON_CONTENT_TYPES = ("application/json", "application/problem+json", "application/ld+json")

HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}


@dataclass
class ParsedRequest:
    method: str = "GET"
    path: str = "/"
    headers: dict[str, str] = field(default_factory=dict)
    query: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    body_json: Any | None = None
    client_ip: str | None = None
    timestamp: float = 0.0
    status_code: int | None = None
    latency_ms: float | None = None
    scheme: str = "http"
    http_version: str = "HTTP/1.1"

    @property
    def content_type(self) -> str:
        for key, value in self.headers.items():
            if key.lower() == "content-type":
                return value.split(";")[0].strip().lower()
        return ""

    @property
    def is_json_body(self) -> bool:
        if self.body_json is not None:
            return True
        return any(self.content_type.startswith(prefix) for prefix in JSON_CONTENT_TYPES)


def normalize_method(method: str | None) -> str:
    return (method or "GET").strip().upper()


def normalize_headers(headers: dict[str, Any] | None) -> dict[str, str]:
    normalized: dict[str, str] = {}
    for key, value in (headers or {}).items():
        name = str(key).strip()
        if not name:
            continue
        if isinstance(value, (list, tuple)):
            value = ", ".join(str(item) for item in value)
        normalized[name] = "" if value is None else str(value)
    return normalized


def parse_query_string(query_string: str | None) -> dict[str, str]:
    if not query_string:
        return {}
    parsed = parse_qs(query_string.lstrip("?"), keep_blank_values=True)
    return {key: values[-1] if values else "" for key, values in parsed.items()}


def parse_json_body(body: bytes, content_type: str = "") -> Any | None:
    if not body:
        return None
    looks_json = any(content_type.startswith(prefix) for prefix in JSON_CONTENT_TYPES)
    try:
        return json.loads(body.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        if looks_json:
            return None
        return None


def _body_to_bytes(body: Any) -> bytes:
    if body is None:
        return b""
    if isinstance(body, bytes):
        return body
    if isinstance(body, bytearray):
        return bytes(body)
    if isinstance(body, str):
        return body.encode("utf-8")
    return json.dumps(body, separators=(",", ":"), default=str).encode("utf-8")


def _extract_client_ip(headers: dict[str, str], trusted_hops: int = 0) -> str:
    """Extract client IP from headers, respecting trusted proxy hop count.

    If trusted_hops > 0, we read from the RIGHT of X-Forwarded-For, skipping
    the last N entries which are assumed to be our trusted proxies.
    """
    forwarded = headers.get("X-Forwarded-For") or headers.get("x-forwarded-for")
    if not forwarded:
        return "0.0.0.0"

    parts = [p.strip() for p in forwarded.split(",")]
    if trusted_hops > 0 and len(parts) > trusted_hops:
        # Trust the last N hops (our proxies), read the client IP from the right
        return parts[-(trusted_hops + 1)]
    # No trusted hops configured: fall back to leftmost (original behavior)
    return parts[0]


def from_payload(payload: dict[str, Any]) -> ParsedRequest:
    """Build a ParsedRequest from the service JSON schema (service/schemas.py)."""
    raw_path = str(payload.get("path") or "/")
    if "?" in raw_path:
        path, _, query_string = raw_path.partition("?")
        inline_query = parse_query_string(query_string)
    else:
        path, inline_query = raw_path, {}

    query = {}
    query.update(inline_query)
    payload_query = payload.get("query")
    if isinstance(payload_query, dict):
        query.update({str(k): str(v) for k, v in payload_query.items()})
    elif isinstance(payload_query, str):
        query.update(parse_query_string(payload_query))

    headers = normalize_headers(payload.get("headers"))
    body_source = payload.get("body")
    if isinstance(body_source, str) and payload.get("body_is_base64"):
        import base64

        try:
            body = base64.b64decode(body_source)
        except Exception:  # noqa: BLE001 - malformed input must not crash scoring
            body = body_source.encode("utf-8")
    else:
        body = _body_to_bytes(body_source)

    body_json = payload.get("body_json")
    if body_json is None:
        body_json = parse_json_body(body, normalize_headers(headers).get("content-type", "").lower())
    elif not isinstance(body_json, (dict, list)):
        body_json = None

    client_ip = payload.get("client_ip")
    if not client_ip:
        from .config import get_settings
        settings = get_settings()
        client_ip = _extract_client_ip(headers, settings.trusted_proxy_hops)
    if not client_ip:
        client_ip = "0.0.0.0"

    return ParsedRequest(
        method=normalize_method(payload.get("method")),
        path=path or "/",
        headers=headers,
        query=query,
        body=body,
        body_json=body_json,
        client_ip=str(client_ip),
        timestamp=parse_timestamp(payload.get("timestamp")),
        status_code=payload.get("status_code"),
        latency_ms=payload.get("latency_ms"),
    )


def parse_raw_http(raw: bytes, client_ip: str | None = None, timestamp: float | None = None) -> ParsedRequest:
    """Parse a raw HTTP/1.1 request (mirror sink / Kafka events)."""
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    if not lines or not lines[0]:
        return ParsedRequest(client_ip=client_ip, timestamp=timestamp or parse_timestamp(None))

    request_line = lines[0].decode("latin-1", errors="replace").split()
    method = request_line[0] if request_line else "GET"
    target = request_line[1] if len(request_line) > 1 else "/"
    version = request_line[2] if len(request_line) > 2 else "HTTP/1.1"

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            continue
        name, sep, value = line.partition(b":")
        if not sep:
            continue
        headers[name.decode("latin-1").strip()] = value.decode("latin-1").strip()

    content_length = headers.get("Content-Length") or headers.get("content-length")
    if content_length is not None:
        with contextlib.suppress(ValueError):
            body = body[: int(content_length)]

    split = urlsplit(target)
    path = unquote(split.path) or "/"
    query = parse_query_string(split.query)
    normalized = normalize_headers(headers)
    content_type = ""
    for key, value in normalized.items():
        if key.lower() == "content-type":
            content_type = value.split(";")[0].strip().lower()
            break

    return ParsedRequest(
        method=normalize_method(method),
        path=path,
        headers=normalized,
        query=query,
        body=body,
        body_json=parse_json_body(body, content_type),
        client_ip=client_ip,
        timestamp=timestamp if timestamp is not None else parse_timestamp(None),
        scheme=split.scheme or "http",
        http_version=version,
    )
