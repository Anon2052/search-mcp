"""search-mcp: web search + URL fetch MCP server (streamable HTTP) + REST API."""

__version__ = "0.1.0"

#: MCP ``serverInfo.version`` reported on initialize. Pinned explicitly:
#: without it FastMCP falls back to a runtime-derived value that drifted
#: from the Official MCP Registry listing (registry 4.0.6 vs live 4.0.5,
#: verified 2026-12-04). Bump together with each registry publish.
#: 4.0.7 (2026-12-09): patch bump for the MCPize checker-cache test;
#: registry re-publish to 4.0.7 follows the deploy.
SERVER_VERSION = "4.0.7"
