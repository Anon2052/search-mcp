"""End-to-end MCP protocol tests via FastMCP's in-memory client."""

from __future__ import annotations

import asyncio

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from search_mcp import SERVER_VERSION
from search_mcp import fetch as fetch_mod
from search_mcp import search as search_mod
from search_mcp.mcp_server import TOOL_SERVERS, mcp


def _run(coro):
    return asyncio.run(coro)


@pytest.fixture()
def stubbed_backends(monkeypatch):
    monkeypatch.setenv("SEARCH_API_KEY", "tvly-test")

    class FakeTavily:
        def __init__(self, api_key=None):
            pass

        def search(self, query, max_results=5, search_depth="basic"):
            return {
                "results": [
                    {
                        "title": "MCP Result",
                        "url": "https://example.com/mcp",
                        "content": "mcp snippet",
                    }
                ]
            }

    monkeypatch.setattr(search_mod, "TavilyClient", FakeTavily)
    monkeypatch.setattr(fetch_mod, "fetch_url", lambda url, timeout=20: "fetched body text")


def test_both_tools_registered():
    async def go():
        async with Client(mcp) as client:
            tools = await client.list_tools()
            return {t.name for t in tools}

    assert _run(go()) == {"search_web", "fetch_url"}


def test_server_info_version_matches_registry():
    # Registry drift regression (2026-12-04): serverInfo must report the
    # Official MCP Registry published version, pinned via SERVER_VERSION
    # on the aggregate server and every per-tool server alike.
    async def go(server):
        async with Client(server) as client:
            return client.server_info

    info = _run(go(mcp))
    assert info.name == "search-mcp"
    assert info.version == SERVER_VERSION == "4.0.7"
    for tool_name, server in TOOL_SERVERS.items():
        tool_info = _run(go(server))
        assert tool_info.name == f"search-mcp-{tool_name}"
        assert tool_info.version == SERVER_VERSION


def test_tool_servers_expose_exactly_one_tool():
    # Alias-mount round (2026-12-04): each /paid/mcp/<tool> mount serves
    # exactly its own tool — the same registration as the aggregate
    # server, nothing more.
    async def go(server):
        async with Client(server) as client:
            return {t.name: t for t in await client.list_tools()}

    aggregate = _run(go(mcp))
    assert set(TOOL_SERVERS) == {"search_web", "fetch_url"}
    for tool_name, server in TOOL_SERVERS.items():
        tools = _run(go(server))
        assert set(tools) == {tool_name}
        assert tools[tool_name].title == aggregate[tool_name].title
        assert tools[tool_name].description == aggregate[tool_name].description


def test_tool_descriptions_present():
    async def go():
        async with Client(mcp) as client:
            return await client.list_tools()

    for tool in _run(go()):
        assert tool.description, f"tool {tool.name} has no description"


def test_tool_titles_and_annotations():
    """Claude directory readiness: every tool exposes a human title plus
    readOnly/destructive/idempotent/openWorld annotation hints."""

    async def go():
        async with Client(mcp) as client:
            return await client.list_tools()

    tools = {t.name: t for t in _run(go())}
    expected = {
        "search_web": ("Search the Web", True),
        "fetch_url": ("Fetch URL as Text", True),
    }
    assert set(tools) == set(expected)
    for name, (title, open_world) in expected.items():
        tool = tools[name]
        assert tool.title == title, f"{name} title"
        ann = tool.annotations
        assert ann is not None, f"{name} missing annotations"
        assert ann.read_only_hint is True, f"{name} readOnlyHint"
        assert ann.destructive_hint is False, f"{name} destructiveHint"
        # Open-world tools fetch live external state, so they are NOT
        # idempotent; closed-world tools are.
        assert ann.idempotent_hint is (not open_world), f"{name} idempotentHint"
        assert ann.open_world_hint is open_world, f"{name} openWorldHint"


def test_mcp_search_web_roundtrip(stubbed_backends):
    async def go():
        async with Client(mcp) as client:
            return await client.call_tool("search_web", {"query": "test query", "count": 3})

    result = _run(go())
    text = "".join(c.text for c in result.content if hasattr(c, "text"))
    assert "MCP Result" in text
    assert "https://example.com/mcp" in text


def test_mcp_fetch_url_roundtrip(stubbed_backends):
    async def go():
        async with Client(mcp) as client:
            return await client.call_tool("fetch_url", {"url": "https://example.com/"})

    result = _run(go())
    text = "".join(c.text for c in result.content if hasattr(c, "text"))
    assert "fetched body text" in text


def test_mcp_search_error_surfaces_cleanly(stubbed_backends, monkeypatch):
    monkeypatch.delenv("SEARCH_API_KEY", raising=False)

    async def go():
        async with Client(mcp) as client:
            return await client.call_tool("search_web", {"query": "q"})

    with pytest.raises(ToolError, match="SEARCH_API_KEY"):
        _run(go())
