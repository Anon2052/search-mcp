"""Error-hint coverage: every tool error names the problem + a Hint:.

MCPize scores "Error Hints" per tool (2026-12-09 rescan: 0/15 on both
search tools). These tests pin the fix: validation failures, unknown
tools, and domain errors all return isError results whose text says
what was wrong, what a valid call looks like, and an example.
"""

from __future__ import annotations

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
    assert "https://example.com" in text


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
