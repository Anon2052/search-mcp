"""FastMCP server: web search + URL fetch tools over streamable HTTP."""

from __future__ import annotations

from typing import Annotated

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from . import SERVER_VERSION
from . import fetch as _fetch
from . import search as _search
from .errors import ErrorHintsMiddleware
from .skills import (
    SKILL_MD,
    SKILL_MIME,
    SKILL_NAME,
    SKILL_URI,
    SkillsExtension,
    skill_frontmatter,
)

mcp = FastMCP(
    "search-mcp",
    version=SERVER_VERSION,
    instructions=(
        "Web search and fetch tools. "
        "search_web: query string + result count -> list of {title, url, snippet}. "
        "fetch_url: fetch a public http(s) URL -> main text content. "
        "Private/loopback hosts are rejected. "
        "Tool errors return isError results whose text names the problem "
        "and carries a Hint: with the valid call shape and an example. "
        f"Skill: {SKILL_URI} (usage instructions for these tools; "
        "SEP-2640: enumerate via skills/list, fetch one via skills/get)."
    ),
    middleware=[ErrorHintsMiddleware(("search_web", "fetch_url"))],
)


@mcp.tool(
    name="search_web",
    title="Search the Web",
    annotations=ToolAnnotations(
        read_only_hint=True, destructive_hint=False, idempotent_hint=False, open_world_hint=True
    ),
)
def search_web(
    query: Annotated[
        str,
        Field(
            min_length=1,
            max_length=1000,
            examples=["bitcoin price today"],
        ),
    ],
    count: Annotated[
        int,
        Field(ge=1, le=10, examples=[5]),
    ] = 5,
) -> list[dict]:
    """Search the web and return titles, URLs, and snippets.

    Use to discover pages on a topic when you do not already have a
    specific URL. Returns ranked result summaries only — to read the
    full text of one result page, pass its URL to fetch_url.

    Example: {"query": "bitcoin price today", "count": 5}

    Errors: an empty query, a non-integer count, or a count outside
    1-10 returns an isError result naming the argument and the valid
    range. A backend failure returns an isError result advising a
    retry. Every error text carries a Hint: with the valid call shape.

    Args:
        query: The search query (non-empty string, max 1000 chars).
        count: Maximum results to return (integer 1-10, default 5).
    """
    try:
        return _search.search_web(query, count=count)
    except _search.SearchError as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool(
    name="fetch_url",
    title="Fetch URL as Text",
    annotations=ToolAnnotations(
        read_only_hint=True, destructive_hint=False, idempotent_hint=False, open_world_hint=True
    ),
)
def fetch_url(
    url: Annotated[
        str,
        Field(
            min_length=1,
            max_length=4096,
            examples=["https://ioconnex.dev/demo/product"],
        ),
    ],
) -> str:
    """Fetch a public http(s) URL and return its main text content as plain text.

    Use to read one specific page you already have the URL for — for
    example a result URL from search_web. Returns the page's main text
    with markup, scripts, and navigation stripped. Only public
    internet hosts are fetched: private, loopback, and link-local
    addresses are rejected, redirects are followed up to 5 hops, and
    pages over 5 MB or without readable text return an error.

    Example: {"url": "https://ioconnex.dev/demo/product"}

    Errors: a non-http(s) URL, a missing hostname, an unresolvable or
    non-public host, an HTTP error status, a timeout, an unsupported
    content type, or a page with no extractable text returns an
    isError result naming the failure. Every error text carries a
    Hint: with the valid call shape and the next step to try.

    Args:
        url: The http(s) URL to fetch (public host with a hostname,
            e.g. https://ioconnex.dev/demo/product). Private/loopback hosts
            are rejected.
    """
    try:
        return _fetch.fetch_url(url)
    except _fetch.FetchError as exc:
        raise ToolError(str(exc)) from exc


@mcp.resource(
    SKILL_URI,
    mime_type=SKILL_MIME,
    name=SKILL_NAME,
    description=skill_frontmatter()["description"],
)
def skill_readme() -> str:
    """SEP-2640 skill payload: usage instructions for this server's tools."""
    return SKILL_MD


# SEP-2640 skills extension: skills/list + skills/get (+ capability declaration).
mcp.add_extension(SkillsExtension())


# --- Per-tool servers (2026-12-04 alias-mount round) ------------------------
# Each cataloged tool is ALSO registered on its own single-tool FastMCP
# server so rest_app can mount it at /paid/mcp/<tool>. The Bazaar indexer
# catalogs a resource per URL, so every tool gets its own paid URL whose
# endpoint serves exactly that one tool. Registrations reuse the SAME
# function objects and the SAME name/title/annotations as the aggregate
# server above — the tool objects are identical, only the server (and
# therefore the mount URL) differs. Without these mounts the alias URLs
# challenged correctly (2026-12-04 price/bazaar fix) but a paid request
# fell through the router to a 404 — settle-then-404. Mirrors the
# doc-convert-mcp per-tool pattern (2026-11-21).


def _single_tool_server(tool_name: str, title: str, annotations, fn) -> FastMCP:  # noqa: ANN001, ANN202
    srv = FastMCP(
        f"search-mcp-{tool_name}",
        version=SERVER_VERSION,
        instructions=(
            f"Single-tool endpoint for the search-mcp {tool_name} tool. "
            "This server exposes exactly one tool; the full tool set lives "
            "on the aggregate search-mcp server. "
            "Tool errors return isError results whose text names the "
            "problem and carries a Hint: with the valid call shape."
        ),
        middleware=[ErrorHintsMiddleware((tool_name,))],
    )
    srv.tool(name=tool_name, title=title, annotations=annotations)(fn)
    return srv


TOOL_SERVERS: dict[str, FastMCP] = {
    "search_web": _single_tool_server(
        "search_web",
        "Search the Web",
        ToolAnnotations(
            read_only_hint=True, destructive_hint=False, idempotent_hint=False, open_world_hint=True
        ),
        search_web,
    ),
    "fetch_url": _single_tool_server(
        "fetch_url",
        "Fetch URL as Text",
        ToolAnnotations(
            read_only_hint=True, destructive_hint=False, idempotent_hint=False, open_world_hint=True
        ),
        fetch_url,
    ),
}
