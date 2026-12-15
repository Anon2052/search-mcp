"""Error-hint coverage: every tool error names the problem + a Hint:.

MCPize scores "Error Hints" per tool (2026-12-09 rescan: 0/15 on both
search tools). These tests pin the fix: validation failures, unknown
tools, and domain errors all return isError results whose text says
what was wrong, what a valid call looks like, and an example.

The transport-gap section pins the follow-up fix: malformed requests
rejected by the MCP SDK below FastMCP (non-object arguments, missing
tool name, batch bodies, unknown methods) used to return bare
-32601/-32602 errors or raw validation dumps; they now carry the same
Hint:/Example: guidance with status, code, and id preserved.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from search_mcp.rest_app import create_app

HEADERS = {"Accept": "application/json, text/event-stream"}


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setenv("X402_ENABLED", "false")
    with TestClient(create_app()) as c:
        yield c


def _call(client, tool: str, arguments: dict) -> dict:
    r = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        },
        headers=HEADERS,
    )
    assert r.status_code == 200
    return r.json()


def _error_text(body: dict) -> str:
    result = body["result"]
    assert result["isError"] is True
    return result["content"][0]["text"]


def test_missing_query_error_carries_hint_and_example(client):
    text = _error_text(_call(client, "search_web", {}))
    assert "query" in text and "required" in text
    assert "Hint:" in text
    assert "bitcoin price today" in text  # example call
    assert "pydantic.dev" not in text


def test_wrong_type_count_error_carries_hint(client):
    text = _error_text(_call(client, "search_web", {"query": "x", "count": "five"}))
    assert "count" in text
    assert "Hint:" in text
    assert "1-10" in text


def test_out_of_range_count_error_carries_hint(client):
    text = _error_text(_call(client, "search_web", {"query": "x", "count": 999}))
    assert "count" in text
    assert "Hint:" in text


def test_unexpected_argument_error_carries_hint(client):
    text = _error_text(_call(client, "search_web", {"query": "x", "bogus": 1}))
    assert "bogus" in text and "not accepted" in text
    assert "Hint:" in text


def test_empty_query_domain_error_carries_hint(client):
    text = _error_text(_call(client, "search_web", {"query": "   "}))
    assert "must not be empty" in text
    assert "Hint:" in text
    assert "Error calling tool" not in text  # clean ToolError text


def test_fetch_non_http_error_carries_hint(client):
    text = _error_text(_call(client, "fetch_url", {"url": "ftp://example.com/file"}))
    assert "only http(s)" in text
    assert "Hint:" in text
    assert "https://ioconnex.dev/demo/product" in text


def test_fetch_private_host_error_carries_hint(client):
    text = _error_text(_call(client, "fetch_url", {"url": "http://127.0.0.1/admin"}))
    assert "non-public IP" in text
    assert "Hint:" in text
    assert "public internet hosts" in text


def test_unknown_tool_error_lists_available_tools(client):
    text = _error_text(_call(client, "no_such_tool_xyz", {}))
    assert "Unknown tool" in text
    assert "search_web" in text and "fetch_url" in text
    assert "Hint:" in text


def test_tool_schemas_declare_bounds_and_examples(client):
    r = client.post(
        "/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, headers=HEADERS
    )
    tools = {t["name"]: t for t in r.json()["result"]["tools"]}
    count_schema = tools["search_web"]["inputSchema"]["properties"]["count"]
    assert count_schema["minimum"] == 1 and count_schema["maximum"] == 10
    query_schema = tools["search_web"]["inputSchema"]["properties"]["query"]
    assert query_schema["minLength"] == 1
    assert query_schema["examples"]
    url_schema = tools["fetch_url"]["inputSchema"]["properties"]["url"]
    assert url_schema["examples"]


def test_tool_descriptions_document_errors(client):
    r = client.post(
        "/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"}, headers=HEADERS
    )
    tools = {t["name"]: t for t in r.json()["result"]["tools"]}
    for name in ("search_web", "fetch_url"):
        assert "Errors:" in tools[name]["description"]
        assert "Example:" in tools[name]["description"]


# --- Transport-level gap: SDK rejects below FastMCP -------------------------


def _post_raw(client, payload, request_id=7):
    return client.post("/mcp", json=payload, headers=HEADERS)


def _assert_transport_hint(r, status: int, code: int, request_id=7) -> dict:
    assert r.status_code == status
    assert r.headers["content-type"].startswith("application/json")
    body = r.json()
    assert body["jsonrpc"] == "2.0"
    assert body["id"] == request_id
    error = body["error"]
    assert error["code"] == code
    assert "Hint:" in error["message"]
    assert "pydantic.dev" not in error["message"]
    assert "Validation error" not in error["message"]
    # Structured form of the same guidance rides in data.
    assert error["data"]["hint"] in error["message"]
    assert "example" in error["data"]
    return body


def _tools_call_payload(params, request_id=7):
    payload = {"jsonrpc": "2.0", "id": request_id, "method": "tools/call"}
    if params is not ...:
        payload["params"] = params
    return payload


@pytest.mark.parametrize("arguments", [[], "a string", 42])
def test_transport_arguments_not_object_hinted(client, arguments):
    r = _post_raw(client, _tools_call_payload({"name": "search_web", "arguments": arguments}))
    body = _assert_transport_hint(r, 200, -32602)
    message = body["error"]["message"]
    assert "'arguments' must be a JSON object" in message
    assert "Example:" in message
    assert "bitcoin price today" in message
    assert body["error"]["data"]["example"] == {
        "name": "search_web",
        "arguments": {"query": "bitcoin price today", "count": 5},
    }


def test_transport_arguments_array_fetch_url_hinted(client):
    r = _post_raw(client, _tools_call_payload({"name": "fetch_url", "arguments": []}))
    body = _assert_transport_hint(r, 200, -32602)
    assert "https://ioconnex.dev/demo/product" in body["error"]["message"]


@pytest.mark.parametrize("params", [{}, {"name": None}, {"name": 42}, {"arguments": {}}])
def test_transport_name_missing_or_invalid_hinted(client, params):
    r = _post_raw(client, _tools_call_payload(params))
    body = _assert_transport_hint(r, 200, -32602)
    message = body["error"]["message"]
    assert "search_web" in message and "fetch_url" in message
    assert "Example:" in message


@pytest.mark.parametrize("params", [..., None])
def test_transport_params_missing_or_null_hinted(client, params):
    r = _post_raw(client, _tools_call_payload(params))
    body = _assert_transport_hint(r, 200, -32602)
    message = body["error"]["message"]
    assert '"name"' in message and '"arguments"' in message
    assert "Example:" in message


def test_transport_params_array_is_hinted_envelope(client):
    r = _post_raw(client, _tools_call_payload([]))
    body = _assert_transport_hint(r, 400, -32602, request_id=None)
    message = body["error"]["message"]
    assert message.startswith("Invalid request: the body must be a single JSON-RPC")
    assert "Example:" in message


def test_transport_batch_body_is_hinted_envelope(client):
    r = _post_raw(
        client,
        [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        ],
    )
    body = _assert_transport_hint(r, 400, -32602, request_id=None)
    message = body["error"]["message"]
    assert "batch arrays are not accepted" in message
    assert body["error"]["data"]["example"]["method"] == "tools/list"


@pytest.mark.parametrize("payload", ["hello", 42, None, True])
def test_transport_non_object_body_is_hinted_envelope(client, payload):
    # Raw content: json=None would send no body at all, not a JSON null.
    r = client.post(
        "/mcp",
        content=json.dumps(payload).encode(),
        headers={**HEADERS, "Content-Type": "application/json"},
    )
    _assert_transport_hint(r, 400, -32602, request_id=None)


def test_transport_not_jsonrpc_object_is_hinted_envelope(client):
    r = _post_raw(client, {"hello": "world"})
    _assert_transport_hint(r, 400, -32602, request_id=None)


def test_transport_initialize_without_params_hinted(client):
    r = _post_raw(client, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    body = _assert_transport_hint(r, 200, -32602, request_id=1)
    message = body["error"]["message"]
    assert "protocolVersion" in message and "clientInfo" in message
    example = body["error"]["data"]["example"]
    assert example["capabilities"] == {}
    # The example params are a working initialize call.
    ok = _post_raw(client, {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": example})
    assert ok.status_code == 200
    assert "result" in ok.json()


def test_transport_unknown_method_hinted(client):
    r = _post_raw(client, {"jsonrpc": "2.0", "id": 9, "method": "bogus/method"})
    body = _assert_transport_hint(r, 200, -32601, request_id=9)
    message = body["error"]["message"]
    assert message.startswith("Method not found")
    assert "tools/call" in message and "tools/list" in message
    assert body["error"]["data"]["method"] == "bogus/method"


def test_transport_per_tool_mount_hint_names_only_its_tool(client):
    r = client.post(
        "/paid/mcp/fetch_url",
        json=_tools_call_payload({"name": "fetch_url", "arguments": "x"}),
        headers=HEADERS,
    )
    body = _assert_transport_hint(r, 200, -32602)
    assert "https://ioconnex.dev/demo/product" in body["error"]["message"]


def test_transport_success_response_untouched(client):
    r = _post_raw(client, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, request_id=2)
    assert r.status_code == 200
    body = r.json()
    assert body["id"] == 2
    assert "error" not in body
    assert {t["name"] for t in body["result"]["tools"]} == {"search_web", "fetch_url"}


def test_transport_parse_error_untouched(client):
    r = client.post(
        "/mcp",
        content=b"this is not json{{{",
        headers={**HEADERS, "Content-Type": "application/json"},
    )
    assert r.status_code == 400
    body = r.json()
    assert body["error"]["code"] == -32700
    assert body["error"]["message"].startswith("Parse error")
    assert "Hint:" not in body["error"]["message"]


def test_transport_notification_still_202(client):
    r = _post_raw(client, {"jsonrpc": "2.0", "method": "bogus/method"})
    assert r.status_code == 202


def test_transport_402_challenge_untouched(client, monkeypatch):
    # x402 on with the free tier off: a malformed tools/call must get the
    # exact 402 challenge, never a hinted rewrite (402 bytes are the
    # payment contract and stay byte-identical).
    monkeypatch.setenv("X402_ENABLED", "true")
    monkeypatch.setenv("X402_PAY_TO", "0x000000000000000000000000000000000000dEaD")
    monkeypatch.setenv("X402_FACILITATOR_URL", "https://x402.test/facilitator")
    monkeypatch.setenv("FREE_TIER_ENABLED", "false")
    with TestClient(create_app()) as paid:
        r = paid.post(
            "/mcp",
            json=_tools_call_payload({"name": "search_web", "arguments": []}),
            headers=HEADERS,
        )
    assert r.status_code == 402
    assert "Hint:" not in r.text
    assert r.json()["x402Version"] == 2


# --- Structured error form + plain corrective phrasing (rubric round 3) ---
# Error results carry the same guidance as machine-readable
# structuredContent, validation problems read as "must be ..." fix
# instructions with a valid example, and prompts/resources not-found
# errors are hinted like every other error surface.


def _structured_error(body: dict) -> dict:
    result = body["result"]
    assert result["isError"] is True
    return result["structuredContent"]["error"]


def test_missing_query_error_has_structured_form(client):
    body = _call(client, "search_web", {})
    err = _structured_error(body)
    assert err["code"] == "invalid_arguments"
    assert err["tool"] == "search_web"
    assert "query" in err["message"]
    assert "Hint:" in err["message"]
    assert err["hint"]
    assert err["example"]["arguments"] == {"query": "bitcoin price today", "count": 5}
    assert err["problems"][0]["argument"] == "query"


def test_validation_text_uses_plain_corrective_phrasing(client):
    text = _error_text(_call(client, "search_web", {}))
    assert "'query' must be a non-empty string" in text
    assert "Valid example:" in text
    text = _error_text(_call(client, "search_web", {"query": "x", "count": "five"}))
    assert "'count' must be an integer between 1 and 10" in text
    assert "Valid example: 5" in text
    assert "unable to parse" not in text  # no raw validator wording
    text = _error_text(_call(client, "fetch_url", {"url": 42}))
    assert "'url' must be a public http(s) URL" in text


def test_multi_problem_error_lists_each_argument(client):
    body = _call(client, "search_web", {"query": 42, "count": "x"})
    err = _structured_error(body)
    assert {p["argument"] for p in err["problems"]} == {"query", "count"}
    text = _error_text(body)
    assert "'query' must be" in text and "'count' must be" in text


def test_domain_error_has_structured_form(client):
    body = _call(client, "fetch_url", {"url": "ftp://example.com/file"})
    err = _structured_error(body)
    assert err["code"] == "tool_error"
    assert "only http(s)" in err["message"]
    assert "http" in err["hint"]
    assert err["example"]["arguments"] == {"url": "https://ioconnex.dev/demo/product"}


def test_unknown_tool_error_has_structured_form(client):
    body = _call(client, "no_such_tool", {})
    err = _structured_error(body)
    assert err["code"] == "unknown_tool"
    assert "search_web" in err["hint"] and "fetch_url" in err["hint"]


def test_prompts_get_unknown_prompt_hinted(client):
    r = _post_raw(
        client,
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "prompts/get",
            "params": {"name": "nope", "arguments": {}},
        },
    )
    assert r.status_code == 200
    err = r.json()["error"]
    assert err["code"] == -32602
    assert "Unknown prompt" in err["message"]
    assert "Hint:" in err["message"]
    assert "prompts/list" in err["data"]["hint"]


def test_resources_read_not_found_hinted(client):
    r = _post_raw(
        client,
        {"jsonrpc": "2.0", "id": 7, "method": "resources/read", "params": {"uri": "file:///nope"}},
    )
    assert r.status_code == 200
    err = r.json()["error"]
    assert err["code"] == -32602
    assert "Hint:" in err["message"]
    assert err["data"]["uri"] == "file:///nope"  # SDK context preserved
    assert err["data"]["example"] == {"uri": "skill://search-mcp/SKILL.md"}
