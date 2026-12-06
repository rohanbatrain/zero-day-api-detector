"""HTTP parsing from both JSON payloads and raw HTTP/1.1 bytes."""

from __future__ import annotations

from src.parser import from_payload, parse_query_string, parse_raw_http


def test_parse_raw_http_request_line_headers_and_json_body():
    body = b'{"product_id":"1234","n":1}'
    raw = (
        b"POST /api/v1/orders?limit=5 HTTP/1.1\r\n"
        b"Host: api.example.com\r\n"
        b"Content-Type: application/json\r\n"
        + f"Content-Length: {len(body)}\r\n".encode("latin-1")
        + b"\r\n"
        + body
    )
    parsed = parse_raw_http(raw, client_ip="203.0.113.9")
    assert parsed.method == "POST"
    assert parsed.path == "/api/v1/orders"
    assert parsed.query == {"limit": "5"}
    assert parsed.body_json == {"product_id": "1234", "n": 1}
    assert parsed.client_ip == "203.0.113.9"
    assert parsed.is_json_body


def test_parse_raw_http_respects_content_length():
    raw = (
        b"POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\n{}trailing-garbage"
    )
    parsed = parse_raw_http(raw)
    assert parsed.body == b"{}"
    assert parsed.body_json == {}


def test_from_payload_flattens_query_and_body():
    payload = {
        "method": "get",
        "path": "/api/v1/products?page=2",
        "query": {"limit": 10},
        "headers": {"X-Forwarded-For": "10.1.2.3, 10.9.9.9"},
        "body": {"a": 1},
    }
    parsed = from_payload(payload)
    assert parsed.method == "GET"
    assert parsed.path == "/api/v1/products"
    assert parsed.query == {"page": "2", "limit": "10"}
    assert parsed.body_json == {"a": 1}
    assert parsed.client_ip == "10.1.2.3"


def test_parse_query_string_keeps_last_value():
    assert parse_query_string("a=1&a=2&b=") == {"a": "2", "b": ""}


def test_malformed_bodies_do_not_crash():
    parsed = parse_raw_http(b"POST /x HTTP/1.1\r\nContent-Type: application/json\r\n\r\nnot-json")
    assert parsed.body_json is None
    parsed = parse_raw_http(b"")
    assert parsed.path == "/"
