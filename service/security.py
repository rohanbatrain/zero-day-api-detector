"""Security primitives shared by the public and mirror services.

* API-key dependencies for ingest / admin endpoints.
* A Content-Length request-size guard.
* Security response headers, including a strict CSP for the dashboard.
* Constant-time key comparison.
"""

from __future__ import annotations

import hmac

from fastapi import Header, HTTPException, Request, status
from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

API_KEY_HEADER = "X-API-Key"


def _matches(expected: str | None, provided: str | None) -> bool:
    if not expected:
        return True
    if not provided:
        return False
    return hmac.compare_digest(expected, provided)


async def require_ingest_key(
    request: Request,
    x_api_key: str | None = Header(default=None, alias=API_KEY_HEADER),
) -> None:
    """Protect endpoints that accept request data (``/score``, ``/observe``)."""
    if not _matches(request.app.state.settings.ingest_api_key, x_api_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid or missing API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )


async def require_admin_key(
    request: Request,
    x_api_key: str | None = Header(default=None, alias=API_KEY_HEADER),
) -> None:
    """Protect feedback, runtime mode changes and the demo test bench."""
    if not _matches(request.app.state.settings.admin_api_key, x_api_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid or missing API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )


class MaxBodySizeMiddleware:
    """Reject requests whose body exceeds the configured limit.

    Checks Content-Length for known-length bodies. For chunked/streaming
    bodies, counts bytes as they are read to enforce the limit.
    """

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max(int(max_bytes), 1)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        raw_length = headers.get("content-length")
        if raw_length:
            try:
                declared = int(raw_length)
            except ValueError:
                response = JSONResponse(
                    {"detail": "invalid Content-Length"}, status_code=status.HTTP_400_BAD_REQUEST
                )
                await response(scope, receive, send)
                return
            if declared > self.max_bytes:
                response = JSONResponse(
                    {"detail": f"request body exceeds {self.max_bytes} bytes"},
                    status_code=413,
                )
                await response(scope, receive, send)
                return

        # For chunked/streaming bodies, wrap receive to count bytes
        if headers.get("transfer-encoding", "").lower() == "chunked" or raw_length is None:
            bytes_received = 0

            async def limited_receive() -> Message:
                nonlocal bytes_received
                message = await receive()
                if message["type"] == "http.request":
                    body = message.get("body", b"")
                    bytes_received += len(body)
                    if bytes_received > self.max_bytes:
                        raise ValueError(f"request body exceeds {self.max_bytes} bytes")
                return message

            try:
                await self.app(scope, limited_receive, send)
            except ValueError as exc:
                response = JSONResponse({"detail": str(exc)}, status_code=413)
                await response(scope, receive, send)
            return

        await self.app(scope, receive, send)


class SecurityHeadersMiddleware:
    """Attach conservative browser security headers to every response."""

    CSP = (
        "default-src 'self'; "
        "img-src 'self' data:; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; "
        "connect-src 'self'; "
        "font-src 'self'; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    )

    def __init__(self, app: ASGIApp, *, production: bool = False) -> None:
        self.app = app
        self.production = production

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        scheme = scope.get("scheme", "http")
        forwarded_proto = Headers(scope=scope).get("x-forwarded-proto", "")

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers.setdefault("X-Content-Type-Options", "nosniff")
                headers.setdefault("X-Frame-Options", "DENY")
                headers.setdefault("Referrer-Policy", "no-referrer")
                headers.setdefault(
                    "Permissions-Policy",
                    "camera=(), microphone=(), geolocation=(), payment=()",
                )
                headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
                if path.startswith("/ui"):
                    headers.setdefault("Content-Security-Policy", self.CSP)
                if self.production and (scheme == "https" or forwarded_proto == "https"):
                    headers.setdefault(
                        "Strict-Transport-Security",
                        "max-age=31536000; includeSubDomains",
                    )
            await send(message)

        await self.app(scope, receive, send_with_headers)
