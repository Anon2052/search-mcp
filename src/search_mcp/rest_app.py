"""Combined ASGI app: REST API + FastMCP (streamable HTTP) + /health.

Run with:  uvicorn search_mcp.rest_app:app --host 0.0.0.0 --port 8000

Requires SEARCH_API_KEY (Tavily) for /search and the search_web MCP tool.
"""

from __future__ import annotations

import asyncio
import collections
import ipaddress
import json
import logging
import os
import threading
import time
from contextlib import AsyncExitStack, asynccontextmanager

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, Field
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from starlette.routing import Route

from . import __version__
from . import fetch as _fetch
from . import search as _search
from .billing import router as billing_router
from .billing import stripe_effective_enabled
from .errors import TOOL_USAGE, is_bare_transport_error, transport_error_hint
from .fetch import FetchError
from .legal_docs import LANDING_PAGE, PRIVACY_POLICY, REFUND_POLICY, SUPPORT_PAGE, TERMS_OF_SERVICE
from .mcp_server import TOOL_SERVERS, mcp
from .search import SearchError
from .x402 import (
    X402PaymentMiddleware,
    discovery_manifest,
    warn_if_payments_live,
    x402_effective_enabled,
)

log = logging.getLogger("search_mcp")

DEFAULT_RATE_LIMIT = os.environ.get("RATE_LIMIT", "60/minute")

# --- MCP transport security (MCPize B-grade fix, 2026-12-08) ---------------
# The MCP streamable-HTTP spec requires servers to validate the Origin
# header (DNS-rebinding defense). FastMCP only enforces Host/Origin checks
# when host_origin_protection is enabled with allowlists; without them the
# checks are disabled. Defaults cover every host this service is
# legitimately reached by (canonical CF hostname, the service's real
# Render hostname that directory health checkers connect through, and
# local dev/test hosts). Render appends a random suffix when a service
# name is taken, so the Render hostname must be the service's actual
# one (search-mcp-tgsn, not search-mcp) — a bare-name guess 421s
# legitimate checkers. Absent Origin always passes (server-side MCP
# clients send none); a present Origin must match the allowlist. Both
# lists are env-overridable (comma-separated) so a new checker/client
# origin can be admitted without a code change.
_DEFAULT_MCP_ALLOWED_HOSTS = (
    "search.ioconnex.dev",
    "search-mcp-tgsn.onrender.com",
    "localhost:*",
    "127.0.0.1:*",
    "testserver",
)
_DEFAULT_MCP_ALLOWED_ORIGINS = (
    "https://ioconnex.dev",
    "https://search.ioconnex.dev",
    "http://localhost:*",
    "https://localhost:*",
    "http://127.0.0.1:*",
    "https://127.0.0.1:*",
)


def _env_list(name: str, default: tuple[str, ...]) -> list[str]:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return list(default)
    return [item.strip() for item in raw.split(",") if item.strip()]


def mcp_allowed_hosts() -> list[str]:
    return _env_list("MCP_ALLOWED_HOSTS", _DEFAULT_MCP_ALLOWED_HOSTS)


def mcp_allowed_origins() -> list[str]:
    return _env_list("MCP_ALLOWED_ORIGINS", _DEFAULT_MCP_ALLOWED_ORIGINS)


def jsonrpc_error_response(
    status_code: int, code: int, message: str, data: dict | None = None
) -> JSONResponse:
    """JSON-RPC 2.0 error envelope for errors raised on the /mcp surface.

    Middleware errors (rate limit, payment-layer 429/503) must speak
    JSON-RPC on /mcp or spec-strict clients and conformance checkers
    score them as malformed. REST paths keep their REST error shapes.
    """
    error: dict = {"code": code, "message": message}
    if data:
        error["data"] = data
    return JSONResponse(
        status_code=status_code,
        content={"jsonrpc": "2.0", "id": None, "error": error},
    )


# Cloudflare edge IP ranges, hardcoded 2026-10-01 from
# https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6.
# Refresh these if Cloudflare publishes an update; stale ranges would
# silently disable the CF-Connecting-IP fast path in _client_ip_from_scope.
_CLOUDFLARE_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        # IPv4
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
        # IPv6
        "2400:cb00::/32",
        "2606:4700::/32",
        "2803:f800::/32",
        "2405:b500::/32",
        "2405:8100::/32",
        "2a06:98c0::/29",
        "2c0f:f248::/32",
    )
)


def _peer_is_cloudflare(peer: str) -> bool:
    """True when the direct TCP peer is a Cloudflare edge IP."""
    try:
        addr = ipaddress.ip_address(peer)
    except ValueError:
        return False
    return any(addr in net for net in _CLOUDFLARE_NETWORKS)


def _client_ip_from_scope(scope) -> str:  # noqa: ANN001, ANN202
    """Proxy-aware client IP for rate limiting (M-3).

    The X-Forwarded-For first entry is trusted ONLY when the direct TCP peer
    is a non-global address (i.e. we are behind Render's load balancer or
    another proxy). A client connecting directly always has a global peer
    address, so a spoofed XFF from a direct connection is ignored.

    When the direct TCP peer is a Cloudflare edge IP (the domain is proxied
    through Cloudflare), CF-Connecting-IP is trusted instead — spoof-proof,
    because the header is honored only for verifiably Cloudflare peers.
    """
    headers = {
        k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])
    }
    client = scope.get("client")
    peer = client[0] if client else ""
    if _peer_is_cloudflare(peer):
        # Proxied through Cloudflare: CF-Connecting-IP carries the real
        # client IP. The header is honored ONLY when the TCP peer is
        # verifiably a Cloudflare edge IP, so spoofing from any other
        # peer is impossible.
        cf_ip = headers.get("cf-connecting-ip", "").strip()
        if cf_ip:
            try:
                ipaddress.ip_address(cf_ip)
                return cf_ip
            except ValueError:
                pass  # garbage header: fall through to existing logic
    try:
        behind_proxy = not ipaddress.ip_address(peer).is_global
    except ValueError:
        # Unparseable peer (e.g. TestClient's "testclient"): a test harness
        # with no real TCP peer — trust XFF as before. A real direct client
        # always presents a parseable global IP, so spoofing stays blocked.
        behind_proxy = True
    if behind_proxy:
        first = headers.get("x-forwarded-for", "").split(",")[0].strip()
        if first:
            try:
                ipaddress.ip_address(first)
                return first
            except ValueError:
                pass  # garbage XFF value: fall through to the peer
    return peer or "unknown"


def _rate_limit_key(request: Request) -> str:
    """slowapi key_func: one bucket per real client IP (M-3)."""
    return _client_ip_from_scope(request.scope)


def _mcp_scope_key(scope) -> str:  # noqa: ANN001, ANN202
    """Key func for the MCP rate-limit wrapper (takes the raw ASGI scope)."""
    return _client_ip_from_scope(scope)


def _parse_per_minute(limit: str) -> int:
    """Parse a slowapi-style limit string ('60/minute') to requests/minute."""
    try:
        count_raw, _, per = limit.strip().partition("/")
        count = int(count_raw)
        factor = {"second": 60, "minute": 1, "hour": 1 / 60, "day": 1 / 1440}.get(
            (per or "minute").strip().lower()
        )
        if factor is None or count <= 0:
            raise ValueError
        return max(1, int(count * factor))
    except (ValueError, AttributeError):
        log.warning("Unparseable RATE_LIMIT=%r; MCP limit defaulting to 60/minute", limit)
        return 60


class _HstsMiddleware:
    """Strict-Transport-Security on every HTTP response.

    Pure ASGI, added outermost in create_app so 402 challenges and
    middleware-generated errors carry it too, not just route
    responses. No includeSubDomains: this host is itself a subdomain
    (search.ioconnex.dev) and must not pin its siblings.
    """

    _VALUE = b"max-age=31536000"

    def __init__(self, app) -> None:  # noqa: ANN001, ANN204
        self._app = app

    async def __call__(self, scope, receive, send) -> None:  # noqa: ANN001, ANN202
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        async def send_with_hsts(message) -> None:  # noqa: ANN001, ANN202
            if message.get("type") == "http.response.start":
                headers = message.setdefault("headers", [])
                if not any(k.lower() == b"strict-transport-security" for k, _ in headers):
                    headers.append((b"strict-transport-security", self._VALUE))
            await send(message)

        await self._app(scope, receive, send_with_hsts)


class _McpRateLimitMiddleware:
    """Per-IP sliding-window rate limiter for the mounted MCP sub-app (H-5).

    SlowAPI's default_limits cannot see through a Starlette Mount (a Mount
    has no ``endpoint`` attribute, so SlowAPI's middleware exempts it),
    which left /mcp/* completely unthrottled — an attacker could burn
    Tavily credits or pile up CPU with no auth while x402 is off. This
    pure-ASGI wrapper applies the same per-minute budget around the MCP app,
    covering both the /mcp/* mount and the bare-/mcp route.
    """

    def __init__(self, app, per_minute: int, key_func) -> None:  # noqa: ANN001, ANN204
        self._app = app
        self._per_minute = per_minute
        self._key_func = key_func
        self._hits: dict[str, collections.deque[float]] = {}
        self._lock = threading.Lock()

    async def __call__(self, scope, receive, send) -> None:  # noqa: ANN001, ANN202
        if scope.get("type") == "http":
            key = self._key_func(scope)
            now = time.monotonic()
            cutoff = now - 60.0
            with self._lock:
                dq = self._hits.get(key)
                if dq is None:
                    dq = self._hits[key] = collections.deque()
                while dq and dq[0] <= cutoff:
                    dq.popleft()
                over = len(dq) >= self._per_minute
                if not over:
                    dq.append(now)
                if len(self._hits) > 20000:  # memory hygiene
                    self._hits = {k: v for k, v in self._hits.items() if v}
            if over:
                resp = jsonrpc_error_response(
                    429,
                    -32000,
                    "Rate limited: too many requests, slow down.",
                    data={"reason": "rate_limited", "retry_after_seconds": 60},
                )
                resp.headers["Retry-After"] = "60"
                await resp(scope, receive, send)
                return
        await self._app(scope, receive, send)


# Transport-level rejects that FastMCP/Starlette emit as text/plain on the
# MCP surface (MCPize rescan 2026-12-08: "does not return proper JSON-RPC
# error format" persisted after the middleware-envelope fix because these
# originate inside the MCP sub-app, below our middleware). Map each to a
# JSON-RPC error code; HTTP status and headers (e.g. Allow on 405) are
# preserved, only the body becomes an envelope.
_MCP_PLAINTEXT_ERROR_CODES = {
    400: -32600,  # Invalid Request (e.g. bad Content-Type)
    403: -32600,  # Invalid Request (forbidden Origin)
    404: -32601,  # Method not found (unknown sub-path under the mount)
    405: -32600,  # Invalid Request (GET/HEAD on a POST-only endpoint)
    421: -32600,  # Invalid Request (misdirected Host)
}
_MCP_PLAINTEXT_ERROR_MESSAGES = {
    400: "Invalid request",
    403: "Forbidden",
    404: "Method not found",
    405: "Method not allowed",
    421: "Misdirected request",
}


# Caps for the transport-hint rewrite below: request bodies are stored
# for error context only up to the request cap (the full body always
# streams downstream unchanged), and JSON responses are buffered only up
# to the response cap (beyond it they flush and stream untouched).
_MCP_REQUEST_CONTEXT_CAP = 256 * 1024
_MCP_RESPONSE_BUFFER_CAP = 512 * 1024


def _mount_tool_names(scope) -> tuple[str, ...]:  # noqa: ANN001, ANN202
    """Tools served by the mount this request hit (per-tool mounts: one)."""
    full_path = scope.get("root_path", "") + scope.get("path", "")
    marker = "/paid/mcp/"
    if marker in full_path:
        name = full_path.split(marker, 1)[1].split("/")[0]
        if name in TOOL_USAGE:
            return (name,)
    return tuple(TOOL_USAGE)


class _McpEnvelopeMiddleware:
    """Rewrite transport errors on the MCP surface as hinted envelopes.

    Two rewrites, both preserving the HTTP status:

    - Plain-text transport rejects for the statuses above become
      JSON-RPC 2.0 error envelopes (existing behavior, unchanged).
    - Bare JSON-RPC transport errors from the MCP SDK (-32601/-32602
      with a bare message or a raw validation dump — see
      ``errors.is_bare_transport_error``) gain a ``Hint:`` and example
      built from the request context, with the JSON-RPC id and error
      code preserved exactly.

    Everything else passes through byte-identical: successful and
    already-hinted responses, tool ``isError`` results, parse errors,
    notifications (202), and payment challenges (402 / any response
    carrying a payment-required header). Request bodies are teed for
    context up to a cap and replayed downstream unchanged; JSON
    responses are buffered only up to a cap, then flushed untouched.
    """

    def __init__(self, app) -> None:  # noqa: ANN001, ANN204
        self._app = app

    async def __call__(self, scope, receive, send) -> None:  # noqa: ANN001, ANN202
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return
        is_post = scope.get("method") == "POST"
        request_stored = bytearray()
        request_overflow = False
        request_complete = False

        async def _receive():  # noqa: ANN202
            nonlocal request_overflow, request_complete
            message = await receive()
            if is_post and message.get("type") == "http.request":
                body = message.get("body", b"")
                if not request_overflow:
                    if len(request_stored) + len(body) <= _MCP_REQUEST_CONTEXT_CAP:
                        request_stored.extend(body)
                    else:
                        request_overflow = True
                        request_stored.clear()
                if not message.get("more_body"):
                    request_complete = True
            return message

        start: dict = {}
        chunks: list[bytes] = []
        buffered_bytes = 0
        mode = "passthrough"  # passthrough | plaintext | json

        def _request_context() -> tuple[object, bool]:
            if request_overflow or not request_complete:
                return None, False
            try:
                return json.loads(bytes(request_stored)), True
            except (ValueError, UnicodeDecodeError):
                return None, False

        async def _flush_buffered(more_body: bool) -> None:
            await send(start)
            await send(
                {"type": "http.response.body", "body": b"".join(chunks), "more_body": more_body}
            )

        async def _send_json_rewritten(body_bytes: bytes) -> None:
            """Send the buffered JSON response, hinted if it qualifies."""
            try:
                payload = json.loads(body_bytes)
            except (ValueError, UnicodeDecodeError):
                payload = None
            error = payload.get("error") if isinstance(payload, dict) else None
            if (
                not isinstance(error, dict)
                or "result" in payload
                or not is_bare_transport_error(error.get("code"), error.get("message"))
            ):
                await _flush_buffered(False)
                return
            request_obj, request_parsed = _request_context()
            new_message, data = transport_error_hint(
                request_obj,
                error["code"],
                error["message"],
                request_parsed=request_parsed,
                tool_names=_mount_tool_names(scope),
            )
            if isinstance(error.get("data"), str) and error["data"]:
                data["method"] = error["data"]
            elif isinstance(error.get("data"), dict):
                # Keep structured context the SDK attached (e.g. the
                # missing resource URI) alongside the hint/example.
                for key, value in error["data"].items():
                    data.setdefault(key, value)
            new_error = dict(error)
            new_error["message"] = new_message
            new_error["data"] = data
            new_payload = dict(payload)
            new_payload["error"] = new_error
            new_body = json.dumps(new_payload, ensure_ascii=False, separators=(",", ":")).encode(
                "utf-8"
            )
            # Preserve status and non-body headers; only content-length
            # changes with the new body.
            headers = [
                (k, v)
                for k, v in start.get("headers", [])
                if k.decode("latin-1").lower() != "content-length"
            ]
            headers.append((b"content-length", str(len(new_body)).encode("latin-1")))
            await send(
                {"type": "http.response.start", "status": start["status"], "headers": headers}
            )
            await send({"type": "http.response.body", "body": new_body, "more_body": False})

        async def _send(message):  # noqa: ANN001, ANN202
            nonlocal mode, buffered_bytes
            if message["type"] == "http.response.start":
                headers = {
                    k.decode("latin-1").lower(): v.decode("latin-1")
                    for k, v in message.get("headers", [])
                }
                ctype = headers.get("content-type", "")
                if message["status"] in _MCP_PLAINTEXT_ERROR_CODES and not ctype.startswith(
                    "application/json"
                ):
                    mode = "plaintext"
                    start.update(message)
                    return
                if (
                    is_post
                    and ctype.startswith("application/json")
                    and message["status"] != 402
                    and message["status"] != 202
                    and "payment-required" not in headers
                    and not message.get("trailers")
                ):
                    mode = "json"
                    start.update(message)
                    return
                await send(message)
                return
            if mode != "passthrough" and message["type"] == "http.response.body":
                chunks.append(message.get("body", b""))
                buffered_bytes += len(chunks[-1])
                if mode == "json" and buffered_bytes > _MCP_RESPONSE_BUFFER_CAP:
                    # Too large to inspect: flush and stream the rest
                    # untouched, byte-identical.
                    mode = "passthrough"
                    await _flush_buffered(bool(message.get("more_body")))
                    return
                if message.get("more_body"):
                    return
                if mode == "json":
                    mode = "passthrough"
                    await _send_json_rewritten(b"".join(chunks))
                    return
                status = start["status"]
                text = b"".join(chunks).decode("utf-8", "replace").strip()
                resp = jsonrpc_error_response(
                    status,
                    _MCP_PLAINTEXT_ERROR_CODES[status],
                    text or _MCP_PLAINTEXT_ERROR_MESSAGES[status],
                )
                # Preserve non-body headers from the original response
                # (Allow on 405, etc.); JSONResponse supplies its own
                # content-type/content-length.
                for k, v in start.get("headers", []):
                    name = k.decode("latin-1").lower()
                    if name not in ("content-type", "content-length"):
                        resp.headers[name] = v.decode("latin-1")
                await resp(scope, receive, send)
                return
            await send(message)

        await self._app(scope, _receive, _send)


class SearchRequest(BaseModel):
    query: str = Field(min_length=1, max_length=500)
    count: int = Field(default=5, ge=1, le=10)


class FetchRequest(BaseModel):
    url: str = Field(min_length=8, max_length=2048)


class _BareMcpAsgi:
    """Serve the MCP ASGI app on a bare mount path (no trailing slash).

    Starlette's Mount only matches /mcp/*, so the router 307-redirects the
    bare /mcp to /mcp/ — and many MCP clients don't follow redirects. This
    endpoint serves the same ASGI app directly, mirroring the child scope a
    Mount would build (path "/" with root_path extended by the mount path).
    ``mount_path`` defaults to "/mcp" (the canonical surface); per-tool
    mounts pass their own "/paid/mcp/<tool>" path (2026-12-04).
    """

    def __init__(self, mcp_asgi, mount_path: str = "/mcp"):  # noqa: ANN001, ANN204
        self.mcp_asgi = mcp_asgi
        self.mount_path = mount_path
        # SlowAPI's middleware builds a route name from endpoint.__name__;
        # plain instances don't have one, so provide it. Per-tool mounts
        # get unique names derived from their mount path.
        if mount_path == "/mcp":
            self.__name__ = "mcp_bare_path"
        else:
            self.__name__ = "mcp_bare_path_" + mount_path.strip("/").replace("/", "_")
        self.__module__ = __name__

    async def __call__(self, scope, receive, send):  # noqa: ANN001, ANN202
        bare = dict(scope)
        bare["path"] = "/"
        bare["root_path"] = scope.get("root_path", "") + self.mount_path
        await self.mcp_asgi(bare, receive, send)


def create_app(rate_limit: str | None = None) -> FastAPI:
    # MCP sub-app first: its lifespan must be handed to the parent FastAPI app,
    # otherwise FastMCP's session task group never initializes and every
    # request 500s ("Task group is not initialized"). path="/" serves the MCP
    # endpoint at the mount root, i.e. POST /mcp (the http_app default path
    # would double it to /mcp/mcp).
    mcp_asgi = mcp.http_app(
        path="/",
        transport="streamable-http",
        stateless_http=True,
        # Plain-JSON responses instead of SSE framing: with stateless
        # per-call payment there is no server-initiated stream to carry,
        # and SSE-framed error bodies read as "HTTP 200 with non-JSON
        # error body" to conformance checkers (MCPize rescan 2026-12-08).
        # Both framings are spec-legal; JSON is the checker-proof one.
        json_response=True,
        # Stateless by design: session IDs are server-optional in the
        # MCP spec, and per-call x402 payment is stateless. Host/Origin
        # validation is the spec-required DNS-rebinding defense;
        # FastMCP defaults it OFF, so enable it explicitly.
        host_origin_protection=True,
        allowed_hosts=mcp_allowed_hosts(),
        allowed_origins=mcp_allowed_origins(),
    )
    mcp_lifespan = mcp_asgi.lifespan  # capture BEFORE wrapping (wrapper has none)
    limit = rate_limit or DEFAULT_RATE_LIMIT
    # H-5: the MCP surface gets its own per-IP rate limiter — SlowAPI's
    # default_limits cannot cover a Starlette Mount (see _McpRateLimitMiddleware).
    mcp_asgi = _McpEnvelopeMiddleware(mcp_asgi)
    mcp_asgi = _McpRateLimitMiddleware(mcp_asgi, _parse_per_minute(limit), _mcp_scope_key)

    # Per-tool MCP apps (2026-12-04 alias-mount round): one single-tool
    # FastMCP app per tool, mounted at /paid/mcp/<tool> below. Each app has
    # its own lifespan; all lifespans are composed into the parent app's.
    tool_asgis: dict[str, object] = {}
    lifespans = [mcp_lifespan]
    for tool_name, tool_srv in TOOL_SERVERS.items():
        tool_asgi = tool_srv.http_app(
            path="/",
            transport="streamable-http",
            stateless_http=True,
            json_response=True,
            host_origin_protection=True,
            allowed_hosts=mcp_allowed_hosts(),
            allowed_origins=mcp_allowed_origins(),
        )
        lifespans.append(tool_asgi.lifespan)  # capture BEFORE wrapping
        tool_asgis[tool_name] = _McpRateLimitMiddleware(
            _McpEnvelopeMiddleware(tool_asgi), _parse_per_minute(limit), _mcp_scope_key
        )

    @asynccontextmanager
    async def _combined_lifespan(app):  # noqa: ANN001, ANN202
        async with AsyncExitStack() as stack:
            for sub_lifespan in lifespans:
                await stack.enter_async_context(sub_lifespan(app))
            yield

    app = FastAPI(
        title="search-mcp",
        version=__version__,
        description="Web search API: search_web (Tavily) + fetch_url (SSRF-guarded).",
        lifespan=_combined_lifespan,
    )

    # x402 metering (env-gated, OFF by default) runs outermost.
    warn_if_payments_live()
    app.add_middleware(X402PaymentMiddleware)

    # M-3: proxy-aware key func — one bucket per real client IP, not one
    # shared bucket keyed on Render's load balancer.
    limiter = Limiter(key_func=_rate_limit_key)

    @app.exception_handler(RateLimitExceeded)
    async def _rate_limit_handler(request, exc):  # noqa: ANN001, ANN202
        return JSONResponse(
            status_code=429,
            content={"error": "rate_limited", "message": "Too many requests, slow down."},
        )

    @app.exception_handler(FetchError)
    async def _fetch_error_handler(request, exc):  # noqa: ANN001, ANN202
        return JSONResponse(status_code=422, content={"error": "fetch_failed", "message": str(exc)})

    @app.exception_handler(httpx.InvalidURL)
    async def _invalid_url_handler(request, exc):  # noqa: ANN001, ANN202
        # httpx.InvalidURL is NOT an httpx.HTTPError subclass, so it escapes
        # fetch_url() uncaught (500). Map it to 503 like other upstream
        # fetch failures instead of letting it 500.
        return JSONResponse(
            status_code=503,
            content={"error": "fetch_failed", "message": f"URL: invalid ({exc})"},
        )

    @app.exception_handler(SearchError)
    async def _search_error_handler(request, exc):  # noqa: ANN001, ANN202
        return JSONResponse(
            status_code=502, content={"error": "search_failed", "message": str(exc)}
        )

    app.state.limiter = limiter
    app.add_middleware(SlowAPIMiddleware)

    # HSTS outermost (last added = first to see the response): covers
    # 402 challenges and middleware errors, not just route responses.
    app.add_middleware(_HstsMiddleware)

    @app.get("/health")
    async def health():
        return {
            "status": "ok",
            "version": __version__,
            # Effective state (enabled/disabled) — never secret values.
            "x402": "enabled" if x402_effective_enabled() else "disabled",
            "stripe": "enabled" if stripe_effective_enabled() else "disabled",
        }

    @app.get("/.well-known/x402", include_in_schema=False)
    @app.get("/.well-known/x402.json", include_in_schema=False)
    async def x402_discovery():
        # Public payment-metadata discovery. Deliberately NOT rate-limited or
        # x402-gated (see EXEMPT_PREFIXES in x402.py): scanners and wallets
        # must be able to read it without paying or authenticating.
        return discovery_manifest()

    # --- Glama connector ownership claim: public, always free ----------------
    # HTTP challenge for glama.ai/mcp/connectors/com.onrender.search-mcp-tgsn/search-mcp.
    # Served verbatim; the "/.well-known" prefix in EXEMPT_PREFIXES keeps x402
    # from 402-challenging it.
    @app.get("/.well-known/glama.json", include_in_schema=False)
    async def glama_claim():
        return {
            "$schema": "https://glama.ai/mcp/schemas/connector.json",
            "claim": "glama_claim_rZE1zWvHzco25hY6XxC-qESh-btji64O",
        }

    # --- mcprush ownership claim: public, always free -----------------------
    # HTTP challenge for mcprush.com/ioconnex/search-mcp (claim filed
    # 2026-11-30). Served verbatim as plain text, one token per line; the
    # "/.well-known" prefix in EXEMPT_PREFIXES keeps x402 from
    # 402-challenging it. Keep until mcprush emails the claim decision,
    # then delete.
    @app.get("/.well-known/mcprush.com-claim.txt", include_in_schema=False)
    async def mcprush_claim():
        return Response(
            content="mcprush.com-5d7121a9696142c8ad5b483e\n",
            media_type="text/plain; charset=utf-8",
        )

    # --- OpenAI ChatGPT apps domain verification ----------------------------
    # The portal verifies control of this host by fetching the bare token as
    # plain text. Token is issued per plugin draft (IOConnex Web Search draft,
    # minted 2026-10-21). The "/.well-known" prefix in EXEMPT_PREFIXES keeps
    # x402 from 402-challenging it.
    @app.get("/.well-known/openai-apps-challenge", include_in_schema=False)
    async def openai_apps_challenge():
        return Response(
            content="vTsnT28VPSZSdvWlugYvsUxWBsaRKkjGKRHDk15G1Ng",
            media_type="text/plain; charset=utf-8",
        )

    # --- Public support page (directory listings' supportURL target) --------
    # Always free: "/support" is in EXEMPT_PREFIXES in x402.py.
    @app.get("/support", include_in_schema=False)
    async def support_page():
        return Response(content=SUPPORT_PAGE, media_type="text/html; charset=utf-8")

    # --- Public landing / live-demo page (ioconnex.dev links to the root) ---
    # Always free: "/" is in EXEMPT_PREFIXES in x402.py (exact-path match).
    @app.get("/", include_in_schema=False)
    async def landing_page():
        return Response(content=LANDING_PAGE, media_type="text/html; charset=utf-8")

    # --- ChatGPT app review demo walkthrough video ---------------------------
    # Public, always free ("/demo-walkthrough.mp4" is in EXEMPT_PREFIXES in
    # x402.py): OpenAI reviewers fetch this URL (the plugin manifest's
    # review.demo_recording_url) during app review. The file ships inside
    # the image at /app/demo-walkthrough.mp4 (DEMO_VIDEO_PATH overrides);
    # 404 when absent so local/dev runs don't need it.
    @app.get("/demo-walkthrough.mp4", include_in_schema=False)
    async def demo_walkthrough():
        video_path = os.environ.get("DEMO_VIDEO_PATH", "/app/demo-walkthrough.mp4")
        if not os.path.isfile(video_path):
            return Response(status_code=404, content="not found", media_type="text/plain")
        return FileResponse(video_path, media_type="video/mp4", filename="demo-walkthrough.mp4")

    app.include_router(billing_router)

    # Public legal documents (Stripe onboarding URLs). Filled-in legal text,
    # served verbatim — see legal_docs.py. No rate limiting and no x402 charge
    # (EXEMPT_PREFIXES): these must always be reachable.
    @app.get("/legal/terms", include_in_schema=False)
    async def legal_terms():  # noqa: ANN202
        return Response(content=TERMS_OF_SERVICE, media_type="text/markdown; charset=utf-8")

    @app.get("/legal/privacy", include_in_schema=False)
    async def legal_privacy():  # noqa: ANN202
        return Response(content=PRIVACY_POLICY, media_type="text/markdown; charset=utf-8")

    @app.get("/legal/refunds", include_in_schema=False)
    async def legal_refunds():  # noqa: ANN202
        return Response(content=REFUND_POLICY, media_type="text/markdown; charset=utf-8")

    # Always-paid alias (2026-10-24): same handler as /search, but the
    # middleware never free-tiers /paid/* — unpaid callers get the 402.
    @app.post("/paid/search")
    @app.post("/search")
    @limiter.limit(limit)
    async def search(request: Request, body: SearchRequest):  # noqa: ANN001, ANN202
        # H-8: TavilyClient is blocking — never stall the event loop for it.
        return {
            "results": await asyncio.to_thread(_search.search_web, body.query, count=body.count)
        }

    # Always-paid alias (2026-12-04): same handler as /fetch, but the
    # middleware never free-tiers /paid/* — unpaid callers get the 402.
    # The 2026-10-24 paid-route batch added /paid/search but missed
    # fetch, leaving this cataloged alias unserved (settle-then-404).
    @app.post("/paid/fetch")
    @app.post("/fetch")
    @limiter.limit(limit)
    async def fetch(request: Request, body: FetchRequest):  # noqa: ANN001, ANN202
        # H-8: the SSRF-guarded fetch is blocking — off the event loop.
        return {"text": await asyncio.to_thread(_fetch.fetch_url, body.url)}

    # MCP over streamable HTTP, mounted at /mcp (stateless: safe to mount).
    app.mount("/mcp", mcp_asgi)

    # Per-tool paid MCP URLs (2026-12-04 alias-mount round): one
    # single-tool MCP app per tool at /paid/mcp/<tool>, so a paid
    # tools/call to a cataloged alias URL actually executes the tool
    # instead of settling into a 404. The middleware prices and
    # challenges these URLs by the path tool (see x402._per_tool_name),
    # and the 402's resource URL is the per-tool URL itself, so the
    # Bazaar indexer credits settled payments against each tool's own
    # resource.
    for tool_name, tool_asgi in tool_asgis.items():
        app.mount(f"/paid/mcp/{tool_name}", tool_asgi)

    # Bare per-tool paths (no trailing slash): a Mount only matches
    # /paid/mcp/<tool>/*, so exact-match Routes serve the bare path
    # directly instead of 307-redirecting (see _BareMcpAsgi).
    for tool_name, tool_asgi in tool_asgis.items():
        app.router.routes.append(
            Route(
                f"/paid/mcp/{tool_name}",
                _BareMcpAsgi(tool_asgi, f"/paid/mcp/{tool_name}"),
                methods=["GET", "POST", "DELETE"],
                include_in_schema=False,
            )
        )

    # Bare /mcp must not 307-redirect: serve the MCP app directly (see
    # _BareMcpAsgi). Appended after the mount; the mount's regex can't match
    # the bare path, so this route handles exactly "/mcp".
    app.router.routes.append(
        Route(
            "/mcp",
            _BareMcpAsgi(mcp_asgi),
            methods=["GET", "POST", "DELETE"],
            include_in_schema=False,
        )
    )

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "search_mcp.rest_app:app",
        host=os.environ.get("HOST", "0.0.0.0"),
        port=int(os.environ.get("PORT", "8000")),
    )
