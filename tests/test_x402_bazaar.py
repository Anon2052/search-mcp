"""Bazaar discovery metadata (manifest-hygiene pass, 2026-10-21).

Covers: the discovery manifest served at BOTH /.well-known/x402 and
/.well-known/x402.json with identical content; x402 v1 ``outputSchema``
inside paymentRequirements; x402 v2 ``extensions.bazaar`` on 402
challenges; and the additive-only guarantee (legacy challenge fields and
free-tier behavior unchanged).

Format references (verified against primary sources 2026-10-21): the x402
Python SDK (x402/extensions/bazaar — ``declare_discovery_extension`` in
resource_service.py, types.py, and the "V1 Support" extractor contract)
and CDP docs "Get discovered (Bazaar)".
"""

from decimal import Decimal

import jsonschema
import pytest
from fastapi.testclient import TestClient

from search_mcp import fetch as fetch_mod
from search_mcp import search as search_mod
from search_mcp import x402 as x402_mod
from search_mcp.rest_app import create_app

from .test_payments import _fake_facilitator, _x402_header

BASE_PAY_TO = "0x000000000000000000000000000000000000dEaD"
SOL_PAY_TO = "So1anaPayToTest1111111111111111111111111111"
FEE_PAYER = "FeePayerTestSo1ana111111111111111111111111"


@pytest.fixture(autouse=True)
def _isolated_billing_db(monkeypatch, tmp_path):
    monkeypatch.setenv("BILLING_DB_PATH", str(tmp_path / "billing.db"))


@pytest.fixture(autouse=True)
def _no_network_discovery(monkeypatch):
    async def _stub_resolve():
        return None

    monkeypatch.setattr(x402_mod, "resolve_solana_fee_payer", _stub_resolve)
    monkeypatch.setattr(x402_mod, "_solana_fee_payer_cache", None)


@pytest.fixture()
def stubbed_backends(monkeypatch):
    monkeypatch.setenv("SEARCH_API_KEY", "tvly-test")

    class FakeTavily:
        def __init__(self, api_key=None):
            pass

        def search(self, query, max_results=5, search_depth="basic"):
            return {"results": [{"title": "T", "url": "https://example.com/1", "content": "s1"}]}

    monkeypatch.setattr(search_mod, "TavilyClient", FakeTavily)
    monkeypatch.setattr(fetch_mod, "fetch_url", lambda url, timeout=20: "clean page text")


def _enable(monkeypatch, **over):
    env = {
        "X402_ENABLED": "true",
        "X402_PAY_TO": BASE_PAY_TO,
        "X402_FACILITATOR_URL": "https://x402.test/facilitator",
        "FREE_TIER_ENABLED": "false",
    }
    env.update(over)
    for k, v in env.items():
        monkeypatch.setenv(k, v)


def _validate_bazaar(extension):
    """The extension's info block must validate against its own schema."""
    jsonschema.validate(extension["info"], extension["schema"])
    assert extension["schema"]["required"] == ["input"]


# ------------------------------------------------------------- manifest


def test_manifest_served_at_both_paths_identically(monkeypatch):
    xc = TestClient(create_app())
    bare = xc.get("/.well-known/x402")
    dotted = xc.get("/.well-known/x402.json")
    assert bare.status_code == dotted.status_code == 200
    assert bare.json() == dotted.json()
    assert bare.json()["prices_usdc"]["search_web"] == "0.01"
    assert "/.well-known/x402" in bare.json()["free_endpoints"]
    assert "/.well-known/x402.json" in bare.json()["free_endpoints"]


# ------------------------------------------------------- v1 outputSchema


def test_requirements_carry_output_schema_for_rest_routes():
    req = x402_mod.build_payment_requirements(
        Decimal("0.01"), "https://search.ioconnex.dev/search", "search_web on search-mcp"
    )
    schema = req["outputSchema"]
    assert schema["input"]["type"] == "http"
    assert schema["input"]["method"] == "POST"
    assert schema["input"]["discoverable"] is True
    assert schema["input"]["bodyType"] == "json"
    assert schema["input"]["bodyFields"] == {"query": "x402 protocol news", "count": 5}
    assert schema["output"]["required"] == ["results"]


def test_requirements_carry_output_schema_for_mcp_tool_call():
    req = x402_mod.build_payment_requirements(
        Decimal("0.01"),
        "https://search.ioconnex.dev/mcp",
        "mcp_tool_call on search-mcp",
        tool_name="fetch_url",
    )
    body = req["outputSchema"]["input"]["bodyFields"]
    assert body["method"] == "tools/call"
    assert body["params"]["name"] == "fetch_url"
    assert body["params"]["arguments"] == {"url": "https://ioconnex.dev/demo/product"}
    assert req["outputSchema"]["output"] == {"type": "string"}


def test_no_output_schema_for_uncatalogued_resources():
    req = x402_mod.build_payment_requirements(
        Decimal("0.01"), "https://search.ioconnex.dev/other", "other"
    )
    assert "outputSchema" not in req
    req = x402_mod.build_payment_requirements(
        Decimal("0.01"), "https://search.ioconnex.dev/mcp", "mcp_tool_call on search-mcp"
    )
    assert "outputSchema" not in req  # no tool name -> nothing truthful to declare


# ------------------------------------------------------ v2 extensions


def test_extensions_bazaar_http_and_mcp_forms_validate():
    http_ext = x402_mod._bazaar_extension("https://search.ioconnex.dev/search")
    _validate_bazaar(http_ext)
    assert http_ext["info"]["input"]["type"] == "http"
    assert http_ext["info"]["input"]["method"] == "POST"
    assert http_ext["info"]["input"]["body"] == {"query": "x402 protocol news", "count": 5}
    assert http_ext["info"]["output"]["type"] == "json"

    mcp_ext = x402_mod._bazaar_extension("https://search.ioconnex.dev/mcp", "search_web")
    _validate_bazaar(mcp_ext)
    # MCP resources are declared in the HTTP input form (type:"mcp" left
    # CDP's validator no HTTP method to check — "input type is not http"
    # — and no /paid/mcp resource ever cataloged despite settled
    # payments; doc-convert live-verified 2026-11-21). The declared body
    # is the JSON-RPC tools/call envelope the route actually accepts.
    assert mcp_ext["info"]["input"]["type"] == "http"
    assert mcp_ext["info"]["input"]["method"] == "POST"
    assert mcp_ext["info"]["input"]["bodyType"] == "json"
    body = mcp_ext["info"]["input"]["body"]
    assert body["jsonrpc"] == "2.0"
    assert body["method"] == "tools/call"
    assert body["params"]["name"] == "search_web"
    assert body["params"]["arguments"] == {"query": "x402 protocol news", "count": 5}
    # The schema's arguments block is the tool's own input schema.
    schema_args = mcp_ext["schema"]["properties"]["input"]["properties"]["body"]["properties"][
        "params"
    ]["properties"]["arguments"]
    assert schema_args["required"] == ["query"]


def test_challenge_carries_extensions_for_rest_route(monkeypatch):
    _enable(monkeypatch)
    xc = TestClient(create_app())
    resp = xc.post("/search", json={"query": "q"})
    assert resp.status_code == 402
    body = resp.json()
    # v2 challenge fields (accepts[] array, CAIP-2 network).
    assert body["error"] == "payment_required"
    assert body["accepts"][0]["payTo"] == BASE_PAY_TO
    assert body["accepts"][0]["amount"] == "10000"
    assert body["paymentRequirements"]["outputSchema"]["input"]["method"] == "POST"
    # New additive block.
    bazaar = body["extensions"]["bazaar"]
    _validate_bazaar(bazaar)
    assert bazaar["info"]["input"]["type"] == "http"
    assert bazaar["info"]["input"]["body"]["query"] == "x402 protocol news"


def test_challenge_carries_extensions_for_mcp_tool_call(monkeypatch):
    _enable(monkeypatch)
    xc = TestClient(create_app())
    resp = xc.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "search_web", "arguments": {"query": "q"}},
        },
    )
    assert resp.status_code == 402
    bazaar = resp.json()["extensions"]["bazaar"]
    _validate_bazaar(bazaar)
    assert bazaar["info"]["input"]["type"] == "http"
    assert bazaar["info"]["input"]["method"] == "POST"
    assert bazaar["info"]["input"]["body"]["params"]["name"] == "search_web"


def test_challenge_extensions_multi_network_shape(monkeypatch):
    _enable(
        monkeypatch,
        X402_NETWORKS="base,solana",
        X402_PAY_TO_SOLANA=SOL_PAY_TO,
        X402_SOLANA_FEE_PAYER=FEE_PAYER,
    )
    xc = TestClient(create_app())
    body = xc.post("/fetch", json={"url": "https://example.com/a"}).json()
    assert isinstance(body["accepts"], list) and len(body["accepts"]) == 2
    assert isinstance(body["paymentRequirements"], list)
    assert all("outputSchema" in entry for entry in body["paymentRequirements"])
    _validate_bazaar(body["extensions"]["bazaar"])
    assert body["extensions"]["bazaar"]["info"]["input"]["type"] == "http"


def test_challenge_without_resource_has_no_extensions():
    requirements = {
        "maxAmountRequired": "10000",
        "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "network": "base",
        "payTo": BASE_PAY_TO,
        "scheme": "exact",
    }
    content = x402_mod.challenge_content("payment_required", requirements)
    assert "extensions" not in content


def test_free_tier_behavior_unchanged(stubbed_backends, monkeypatch):
    _enable(monkeypatch, FREE_TIER_ENABLED="true")
    xc = TestClient(create_app())
    resp = xc.post("/search", json={"query": "hello"})
    assert resp.status_code == 200
    assert resp.json()["results"][0]["title"] == "T"


# --------------------------------------- per-tool paid MCP aliases (2026-12-04)
#
# Regression: /paid/mcp/<tool> aliases were missing from the price and
# bazaar maps, so their 402s charged the $0.015 generic fallback with no
# extensions.bazaar — CDP discovery never credited settled tools/call
# payments against these catalog resources (attribution gap).

_ALIAS_CASES = [
    ("search_web", "10000", {"query": "q"}),
    ("fetch_url", "10000", {"url": "https://example.com/a"}),
]


def _decode_payment_required(resp):
    import base64
    import json

    raw = resp.headers["payment-required"]
    return json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))


@pytest.mark.parametrize("tool,amount,body", _ALIAS_CASES)
def test_paid_mcp_alias_challenge_price_and_bazaar(monkeypatch, tool, amount, body):
    _enable(monkeypatch)
    xc = TestClient(create_app())
    resp = xc.post(f"/paid/mcp/{tool}", json=body)
    assert resp.status_code == 402
    challenge = _decode_payment_required(resp)
    assert challenge["resource"]["url"].endswith(f"/paid/mcp/{tool}")
    assert challenge["accepts"][0]["amount"] == amount
    bazaar = challenge["extensions"]["bazaar"]
    _validate_bazaar(bazaar)
    assert bazaar["info"]["input"]["type"] == "http"
    assert bazaar["info"]["input"]["method"] == "POST"
    assert bazaar["info"]["input"]["body"]["method"] == "tools/call"
    assert bazaar["info"]["input"]["body"]["params"]["name"] == tool
    # Body carries the same extension + v1 outputSchema envelope.
    assert resp.json()["extensions"]["bazaar"]["info"]["input"]["body"]["params"]["name"] == tool
    envelope = resp.json()["paymentRequirements"]["outputSchema"]["input"]["bodyFields"]
    assert envelope["method"] == "tools/call"
    assert envelope["params"]["name"] == tool


@pytest.mark.parametrize("tool,amount,body", _ALIAS_CASES)
def test_paid_mcp_alias_get_probe_gets_challenge(monkeypatch, tool, amount, body):
    # Directory indexers probe unpaid; a GET must answer the 402 challenge
    # (with bazaar metadata), not fall through to the router.
    _enable(monkeypatch)
    xc = TestClient(create_app())
    resp = xc.get(f"/paid/mcp/{tool}")
    assert resp.status_code == 402
    challenge = _decode_payment_required(resp)
    assert challenge["accepts"][0]["amount"] == amount
    assert challenge["extensions"]["bazaar"]["info"]["input"]["type"] == "http"
    assert challenge["extensions"]["bazaar"]["info"]["input"]["body"]["params"]["name"] == tool


def test_paid_mcp_alias_requirements_carry_output_schema():
    req = x402_mod.build_payment_requirements(
        Decimal("0.01"),
        "https://search.ioconnex.dev/paid/mcp/fetch_url",
        "fetch_url on search-mcp",
    )
    body = req["outputSchema"]["input"]["bodyFields"]
    assert body["method"] == "tools/call"
    assert body["params"]["name"] == "fetch_url"


def test_paid_mcp_unknown_tool_not_challenged(monkeypatch):
    # REST-alias round (2026-12-04): an unknown /paid/* path has no
    # route behind it, so it must never be challenged — a payer would
    # settle into a 404. It passes through and the router answers 404.
    _enable(monkeypatch)
    xc = TestClient(create_app())
    resp = xc.post("/paid/mcp/not_a_tool", json={})
    assert resp.status_code == 404


# --------------------------------------- per-tool alias mounts (2026-12-04)
#
# The price/bazaar fix above made the alias 402s correct, but no route
# served /paid/mcp/<tool>: a paid request settled, then 404'd. The
# mounts (mcp_server.TOOL_SERVERS) close that gap — a paid tools/call
# now executes the tool on its single-tool endpoint.

_ALIAS_CALL_CASES = [
    ("search_web", "10000", {"query": "q", "count": 1}, "example.com/1"),
    ("fetch_url", "10000", {"url": "https://example.com/a"}, "clean page text"),
]


def _mcp_sse_result(resp):
    """Parse the JSON-RPC payload (plain JSON; SSE branch kept for robustness)."""
    import json

    assert resp.status_code == 200, resp.text
    if "application/json" in resp.headers["content-type"]:
        return resp.json()
    assert "text/event-stream" in resp.headers["content-type"]
    for line in resp.text.splitlines():
        if line.startswith("data: "):
            return json.loads(line[len("data: ") :])
    raise AssertionError(f"no data event in MCP response: {resp.text!r}")


def _tools_call(tool, arguments):
    return {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }


@pytest.mark.parametrize("tool,amount,arguments,expected_text", _ALIAS_CALL_CASES)
def test_paid_mcp_alias_serves_tool_call(
    stubbed_backends, monkeypatch, tool, amount, arguments, expected_text
):
    # Settle-then-404 regression: a verified payment must EXECUTE the
    # tool on the single-tool mount and return its output, not 404.
    _enable(monkeypatch)
    _fake_facilitator(monkeypatch, valid=True)
    with TestClient(create_app()) as xc:
        resp = xc.post(
            f"/paid/mcp/{tool}",
            json=_tools_call(tool, arguments),
            headers=_x402_header(value_atomic=int(amount)),
        )
    result = _mcp_sse_result(resp)["result"]
    assert result["isError"] is False
    text = "".join(c["text"] for c in result["content"] if c.get("type") == "text")
    assert expected_text in text


def test_paid_mcp_alias_trailing_slash_serves(stubbed_backends, monkeypatch):
    # The Mount serves the slash form too; it must price by the path
    # tool (not the generic fallback) so a canonical payment serves.
    _enable(monkeypatch)
    _fake_facilitator(monkeypatch, valid=True)
    with TestClient(create_app()) as xc:
        resp = xc.post(
            "/paid/mcp/search_web/",
            json=_tools_call("search_web", {"query": "q", "count": 1}),
            headers=_x402_header(value_atomic=10000),
        )
    assert _mcp_sse_result(resp)["result"]["isError"] is False


def test_paid_mcp_alias_discovery_stays_free(monkeypatch):
    # The mount is a real MCP endpoint: initialize / tools/list must
    # work pre-payment (as on /mcp) so a client can handshake, while
    # tools/call still challenges (covered above).
    _enable(monkeypatch)
    with TestClient(create_app()) as xc:
        init = xc.post(
            "/paid/mcp/search_web",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "0"},
                },
            },
        )
        assert _mcp_sse_result(init)["result"]["serverInfo"]["name"] == "search-mcp-search_web"
        listing = xc.post(
            "/paid/mcp/search_web",
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        )
        tools = _mcp_sse_result(listing)["result"]["tools"]
        assert [t["name"] for t in tools] == ["search_web"]


def test_paid_mcp_alias_wrong_tool_isolated(stubbed_backends, monkeypatch):
    # Single-tool isolation: the search_web mount does not serve
    # fetch_url, even paid at the mount's own price.
    _enable(monkeypatch)
    _fake_facilitator(monkeypatch, valid=True)
    with TestClient(create_app()) as xc:
        resp = xc.post(
            "/paid/mcp/search_web",
            json=_tools_call("fetch_url", {"url": "https://example.com/a"}),
            headers=_x402_header(value_atomic=10000),
        )
    result = _mcp_sse_result(resp)["result"]
    assert result["isError"] is True
    assert "Unknown tool" in result["content"][0]["text"]


def test_per_tool_sets_stay_in_sync():
    # The per-tool URL set, the mounted servers, the price map, and the
    # bazaar table must name exactly the same tools — drift between
    # them is what produced the attribution gap and settle-then-404.
    from search_mcp.mcp_server import TOOL_SERVERS

    assert set(x402_mod.PER_TOOL_MCP_TOOLS) == set(TOOL_SERVERS)
    assert set(x402_mod.PER_TOOL_MCP_TOOLS) == set(x402_mod.PER_TOOL_DEFAULTS_USDC)
    assert set(x402_mod.PER_TOOL_MCP_TOOLS) == set(x402_mod._BAZAAR_TOOLS)
    for tool in x402_mod.PER_TOOL_MCP_TOOLS:
        assert x402_mod.REST_PRICE_MAP[f"/paid/mcp/{tool}"] == tool
        assert x402_mod._per_tool_name(f"/paid/mcp/{tool}") == tool
        assert x402_mod._per_tool_name(f"/paid/mcp/{tool}/") == tool
    assert x402_mod._per_tool_name("/paid/mcp/not_a_tool") is None
    assert x402_mod._per_tool_name("/mcp") is None


# --------------------------------------- always-paid REST aliases (2026-12-04)
#
# Regression: the 2026-10-24 paid-route batch added /paid/search but
# missed /paid/fetch. The cataloged alias was absent from
# REST_PRICE_MAP, so its 402 charged the $0.015 generic fallback
# instead of fetch_url's canonical $0.01 — and no route served it, so
# a paid request settled, then 404'd. Both halves are fixed together.

_REST_BODIES = {
    "search_web": {"query": "q"},
    "fetch_url": {"url": "https://example.com/a"},
}


def _atomic(price_usdc: Decimal) -> str:
    return str(int(price_usdc * 1_000_000))


def test_paid_fetch_challenge_price_and_bazaar(monkeypatch):
    _enable(monkeypatch)
    xc = TestClient(create_app())
    resp = xc.post("/paid/fetch", json=_REST_BODIES["fetch_url"])
    assert resp.status_code == 402
    challenge = _decode_payment_required(resp)
    assert challenge["resource"]["url"].endswith("/paid/fetch")
    assert challenge["accepts"][0]["amount"] == "10000"
    bazaar = challenge["extensions"]["bazaar"]
    _validate_bazaar(bazaar)
    assert bazaar["info"]["input"]["type"] == "http"
    assert bazaar["info"]["input"]["method"] == "POST"
    assert bazaar["info"]["input"]["body"]["url"] == "https://ioconnex.dev/demo/product"
    # Body carries the same extension + v1 outputSchema envelope.
    assert resp.json()["extensions"]["bazaar"]["info"]["input"]["type"] == "http"
    assert resp.json()["paymentRequirements"]["outputSchema"]["input"]["method"] == "POST"


def test_paid_fetch_serves_after_payment(stubbed_backends, monkeypatch):
    # Settle-then-404 regression: a verified payment at the canonical
    # amount must EXECUTE fetch_url and return its output, not 404.
    _enable(monkeypatch)
    _fake_facilitator(monkeypatch, valid=True)
    with TestClient(create_app()) as xc:
        resp = xc.post(
            "/paid/fetch",
            json=_REST_BODIES["fetch_url"],
            headers=_x402_header(value_atomic=10000),
        )
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"text": "clean page text"}


def test_every_rest_route_prices_from_the_map(monkeypatch):
    # No REST route may fall through to the generic fallback price:
    # every served POST path outside /mcp and the per-tool mounts is
    # in REST_PRICE_MAP, every map key is served, and each unpaid
    # challenge charges its tool's canonical amount with bazaar.
    app = create_app()
    post_paths = {
        route.path for route in app.routes if "POST" in (getattr(route, "methods", None) or set())
    }
    per_tool = {f"/paid/mcp/{tool}" for tool in x402_mod.PER_TOOL_MCP_TOOLS}
    rest_paths = post_paths - {"/mcp"} - per_tool
    assert rest_paths == set(x402_mod.REST_PRICE_MAP) - per_tool
    assert set(x402_mod.REST_PRICE_MAP) <= post_paths

    _enable(monkeypatch)
    xc = TestClient(app)
    for path, tool in sorted(x402_mod.REST_PRICE_MAP.items()):
        if path in per_tool:
            continue  # MCP-alias challenges covered above
        resp = xc.post(path, json=_REST_BODIES[tool])
        assert resp.status_code == 402, path
        challenge = _decode_payment_required(resp)
        assert challenge["accepts"][0]["amount"] == _atomic(
            x402_mod.PER_TOOL_DEFAULTS_USDC[tool]
        ), path
        _validate_bazaar(challenge["extensions"]["bazaar"])


def test_unknown_paths_are_never_challenged(monkeypatch):
    # Unknown paths (incl. /paid/* misses and the aggregate
    # /paid/mcp) have no route behind them: never challenged, so no
    # payer can settle into a 404. The router answers 404 directly.
    _enable(monkeypatch)
    xc = TestClient(create_app())
    for path in ("/paid", "/paid/mcp", "/paid/nope", "/paid/fetch/extra", "/nope", "/a/b"):
        resp = xc.post(path, json={})
        assert resp.status_code == 404, path


# --------------------------------- EXTENSION-RESPONSES logging (2026-12-06)
#
# CDP reports Bazaar discovery outcomes ONLY in the facilitator's
# EXTENSION-RESPONSES header. The type:"mcp" declaration rejection was
# invisible in Search/Prices logs for weeks because nothing read it;
# _log_extension_responses (mirrored from doc-convert) closes that gap.


def _resp_with_extension_header(payload):
    import base64
    import json

    import httpx

    headers = {}
    if payload is not None:
        headers["extension-responses"] = base64.b64encode(json.dumps(payload).encode()).decode()
    return httpx.Response(200, headers=headers)


def test_log_extension_responses_rejected(caplog):
    resp = _resp_with_extension_header(
        {"bazaar": {"status": "rejected", "rejectedReason": "input type is not http"}}
    )
    with caplog.at_level("WARNING", logger="search_mcp.x402"):
        x402_mod._log_extension_responses(resp, "/settle")
    assert "bazaar discovery REJECTED" in caplog.text
    assert "input type is not http" in caplog.text


def test_log_extension_responses_success(caplog):
    resp = _resp_with_extension_header({"bazaar": {"status": "success"}})
    with caplog.at_level("WARNING", logger="search_mcp.x402"):
        x402_mod._log_extension_responses(resp, "/verify")
    assert "bazaar discovery status=success" in caplog.text


def test_log_extension_responses_missing_or_garbage_never_raises(caplog):
    import httpx

    x402_mod._log_extension_responses(httpx.Response(200), "/settle")
    garbage = httpx.Response(200, headers={"extension-responses": "!!!not-base64!!!"})
    with caplog.at_level("WARNING", logger="search_mcp.x402"):
        x402_mod._log_extension_responses(garbage, "/settle")
    assert "unparseable EXTENSION-RESPONSES header" in caplog.text
