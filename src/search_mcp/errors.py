"""Actionable error hints for MCP tool responses.

MCPize's health check scores "Error Hints" per tool: an error result
should tell the calling agent what was wrong, what a valid call looks
like, and what to do next — not just that the call failed. Three layers
deliver that here:

1. Domain errors (``SearchError`` / ``FetchError``) carry a ``Hint:``
   suffix at the raise site (see ``hinted``), so the guidance is the
   same on the MCP and REST surfaces.
2. Tool functions re-raise domain errors as ``ToolError`` so the text
   reaches the client verbatim instead of behind FastMCP's generic
   "Error calling tool" prefix.
3. ``ErrorHintsMiddleware`` rewrites the errors FastMCP produces
   itself — argument-validation failures and unknown-tool calls — into
   the same shape, and appends the tool's usage hint to any tool error
   that still lacks one.
4. Transport-level JSON-RPC errors from the MCP SDK below FastMCP
   (bare -32601/-32602 messages and raw validation dumps) are hinted
   by ``transport_error_hint`` here, applied by the envelope
   middleware in ``rest_app`` which sees the raw request and response.
5. Every tool error result also carries the same guidance as
   machine-readable ``structuredContent`` (an ``error`` object with
   code, message, hint, example, and per-argument problems), and
   validation problems are phrased as plain corrective requirements
   ("'count' must be an integer between 1 and 10. Valid example: 5")
   instead of raw validator wording, so an agent can fix its call
   from either the text or the structured form. Transport errors
   for unknown prompts and missing resources are hinted too.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from fastmcp.exceptions import NotFoundError, ToolError, ValidationError
from fastmcp.server.middleware import Middleware
from fastmcp.tools.base import ToolResult
from mcp import types as mt

if TYPE_CHECKING:
    from fastmcp.server.middleware import CallNext, MiddlewareContext

# One-line "what a valid call looks like" per tool, used in error text.
TOOL_USAGE: dict[str, str] = {
    "search_web": (
        'search_web takes {"query": "<non-empty search string>", '
        '"count": <integer 1-10, default 5>}. '
        'Example: {"query": "bitcoin price today", "count": 5}.'
    ),
    "fetch_url": (
        'fetch_url takes {"url": "<public http(s) URL>"}. '
        'Example: {"url": "https://ioconnex.dev/demo/product"}. '
        "Private, loopback, and other non-public hosts are rejected."
    ),
}


def hinted(message: str, hint: str) -> str:
    """Append an actionable hint to an error message."""
    sep = " " if message.endswith(".") else ". "
    return f"{message}{sep}Hint: {hint}"


# Plain corrective requirement + a valid example value per argument,
# used to phrase validation problems as fixable instructions instead
# of raw validator wording.
TOOL_PARAM_GUIDANCE: dict[str, dict[str, tuple[str, str]]] = {
    "search_web": {
        "query": (
            "must be a non-empty string of 1-1000 characters",
            '"bitcoin price today"',
        ),
        "count": ("must be an integer between 1 and 10 (default 5)", "5"),
    },
    "fetch_url": {
        "url": (
            "must be a public http(s) URL string of 1-4096 characters",
            '"https://ioconnex.dev/demo/product"',
        ),
    },
}


def _describe_validation_error(tool_name: str, err: dict) -> tuple[str, dict]:
    """One validation problem as (plain-language text, structured form)."""
    loc = ".".join(str(part) for part in err.get("loc", ())) or "arguments"
    kind = err.get("type", "")
    guidance = TOOL_PARAM_GUIDANCE.get(tool_name, {}).get(loc)
    got = err.get("input")
    got_text = repr(got)
    if len(got_text) > 60:
        got_text = got_text[:57] + "..."
    if kind in ("missing", "missing_argument"):
        text = f"argument '{loc}' is required but was not provided"
        if guidance:
            text += f"; '{loc}' {guidance[0]}. Valid example: {guidance[1]}"
        return text, {"argument": loc, "problem": "required argument was not provided"}
    if kind == "unexpected_keyword_argument":
        valid = ", ".join(TOOL_PARAM_GUIDANCE.get(tool_name, {})) or "none"
        text = f"argument '{loc}' is not accepted by this tool; valid arguments are: {valid}"
        return text, {"argument": loc, "problem": "argument is not accepted by this tool"}
    if guidance:
        text = f"argument '{loc}' {guidance[0]} (got {got_text}). Valid example: {guidance[1]}"
        return text, {
            "argument": loc,
            "problem": f"'{loc}' {guidance[0]}",
            "received": got_text,
        }
    detail = err.get("msg", "invalid value")
    return f"argument '{loc}': {detail} (got {got_text})", {
        "argument": loc,
        "problem": detail,
        "received": got_text,
    }


def _validation_problems(tool_name: str, error: ValidationError) -> tuple[list[str], list[dict]]:
    cause = error.__cause__
    errors = getattr(cause, "errors", None)
    if callable(errors):
        described = [_describe_validation_error(tool_name, err) for err in errors()]
        if described:
            return [text for text, _ in described], [form for _, form in described]
    return [str(error)], []


def validation_message(tool_name: str, error: ValidationError) -> str:
    """Render a FastMCP argument-validation failure with a usage hint."""
    problems, _ = _validation_problems(tool_name, error)
    usage = TOOL_USAGE.get(tool_name, "")
    text = f"Invalid arguments for tool '{tool_name}': " + "; ".join(problems) + "."
    if usage:
        text = hinted(text, usage)
    return text


def error_result(
    tool_name: str,
    code: str,
    text: str,
    hint: str,
    problems: list[dict] | None = None,
) -> ToolResult:
    """A tool error result: hinted text plus the structured error form.

    The structured form mirrors the text so an agent can act on either:
    ``error.code`` classifies the failure, ``error.hint`` and
    ``error.example`` give the fix, and ``error.problems`` (validation
    failures only) lists each offending argument.
    """
    error: dict = {"code": code, "tool": tool_name, "message": text, "hint": hint}
    example = TOOL_EXAMPLE_ARGUMENTS.get(tool_name)
    if example is not None:
        error["example"] = {"arguments": example}
    if problems:
        error["problems"] = problems
    return ToolResult(
        content=[mt.TextContent(type="text", text=text)],
        structured_content={"error": error},
        is_error=True,
    )


def unknown_tool_message(tool_name: str, available: tuple[str, ...]) -> str:
    """Render an unknown-tool call with the list of valid tools."""
    names = ", ".join(available)
    return hinted(
        f"Unknown tool: {tool_name!r}",
        f"this server provides {len(available)} tool(s): {names}. "
        "Call tools/list to see each tool's arguments, then retry with one of those names.",
    )


# --- Transport-level JSON-RPC error hints (layer 4) -------------------------
# The MCP SDK rejects some malformed requests below FastMCP's middleware,
# before any tool runs: a non-object "arguments", a missing tool name, a
# batch-array body, an "initialize" with no params, an unknown method.
# Those surface as bare JSON-RPC errors ("Invalid request parameters",
# "Method not found") or raw validation dumps — no hint, no example.
# The helpers below build the same Hint:/Example: guidance for them from
# the request context, so a calling agent can fix its request and retry.

# Methods this server answers (notifications/* are accepted silently).
SUPPORTED_METHODS: tuple[str, ...] = (
    "initialize",
    "ping",
    "tools/list",
    "tools/call",
    "resources/list",
    "resources/read",
    "resources/templates/list",
    "prompts/list",
    "prompts/get",
    "logging/setLevel",
    "notifications/*",
)

# A valid arguments object per tool, used as the structured example.
TOOL_EXAMPLE_ARGUMENTS: dict[str, dict] = {
    "search_web": {"query": "bitcoin price today", "count": 5},
    "fetch_url": {"url": "https://ioconnex.dev/demo/product"},
}

_EXAMPLE_TOOLS_LIST_REQUEST: dict = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}

_EXAMPLE_INITIALIZE_PARAMS: dict = {
    "protocolVersion": "2025-06-18",
    "capabilities": {},
    "clientInfo": {"name": "example-client", "version": "1.0"},
}

_ENVELOPE_MESSAGE = "Invalid request: the body must be a single JSON-RPC 2.0 request object"

_BARE_TRANSPORT_MESSAGES = ("Invalid request parameters", "Method not found")

# SDK not-found messages that name the missing item but give no fix.
_BARE_NOT_FOUND_PREFIXES = ("Unknown prompt", "Resource not found", "Unknown resource")

# Prompts and resources this server actually serves (prompts/list and
# resources/list are the live source; these constants mirror them for
# error text). Search serves no prompts and one skill resource.
PROMPT_NAMES: tuple[str, ...] = ()
RESOURCE_URIS: tuple[str, ...] = ("skill://search-mcp/SKILL.md",)


def is_bare_transport_error(code: object, message: object) -> bool:
    """True for the unhinted SDK error shapes layer 4 rewrites.

    Only -32601/-32602 errors whose message is a bare short string, a
    raw validation dump, or a bare not-found notice qualify.
    Already-hinted errors, parse errors (-32700), and every other code
    are left alone.
    """
    if code not in (-32601, -32602) or not isinstance(message, str):
        return False
    text = message.strip()
    if "Hint:" in text:
        return False
    return (
        text in _BARE_TRANSPORT_MESSAGES
        or text.startswith(_BARE_NOT_FOUND_PREFIXES)
        or "pydantic.dev" in text
        or text.startswith("Validation error:")
    )


def _example_params(tool_name: str) -> dict:
    return {"name": tool_name, "arguments": TOOL_EXAMPLE_ARGUMENTS[tool_name]}


def _tools_call_hint(params: object, tool_names: tuple[str, ...]) -> tuple[str, dict]:
    """Hint + example params for a tools/call transport rejection."""
    first_tool = tool_names[0] if tool_names else "search_web"
    if not isinstance(params, dict):
        example = _example_params(first_tool)
        hint = (
            'tools/call requires "params" as a JSON object with "name" (the tool '
            'to run) and "arguments" (that tool\'s arguments object): '
            '{"name": "<tool name>", "arguments": {...}}. '
            f"Example: {json.dumps(example)}."
        )
        return hint, example
    name = params.get("name")
    if not isinstance(name, str) or name not in TOOL_USAGE:
        names = ", ".join(tool_names)
        example = _example_params(first_tool)
        hint = (
            f'"params.name" must be a string naming one of this server\'s tools: '
            f"this server provides {len(tool_names)} tool(s): {names}. "
            "Call tools/list to see each tool's arguments, then retry with one "
            f"of those names. Example: {json.dumps(example)}."
        )
        return hint, example
    hint = TOOL_USAGE[name]
    if "arguments" in params:
        arguments = params["arguments"]
        if arguments is not None and not isinstance(arguments, dict):
            hint = "'arguments' must be a JSON object. " + hint
    return hint, _example_params(name)


def transport_error_hint(
    request: object,
    code: int,
    original_message: str,
    *,
    request_parsed: bool = True,
    tool_names: tuple[str, ...] | None = None,
) -> tuple[str, dict]:
    """Build the hinted replacement for a bare transport error.

    Returns ``(new_message, data)`` where the message keeps the short
    original wording (or the envelope wording for body-shape failures)
    plus a ``Hint:`` suffix, and ``data`` is the structured
    ``{"hint": ..., "example": ...}`` form of the same guidance. The
    caller preserves the HTTP status, JSON-RPC id, and error code.
    ``request`` is the parsed request body; pass ``request_parsed=False``
    when the body could not be captured (too large / unparseable) and a
    generic hint is used instead.
    """
    names = tool_names or tuple(TOOL_USAGE)
    method: str | None = None
    params: object = None
    params_present = False
    envelope_failure = False
    if request_parsed:
        if not isinstance(request, dict):
            envelope_failure = True
        else:
            raw_method = request.get("method")
            method = raw_method if isinstance(raw_method, str) else None
            params_present = "params" in request
            params = request.get("params")
            if method is None:
                envelope_failure = True
            elif params_present and params is not None and not isinstance(params, dict):
                envelope_failure = True

    if code == -32601:
        example = dict(_EXAMPLE_TOOLS_LIST_REQUEST)
        hint = (
            f"this server supports these methods: {', '.join(SUPPORTED_METHODS)} "
            "(notifications are accepted without a response). "
            f"Example: {json.dumps(example)}."
        )
        base = "Method not found"
    elif method == "tools/call":
        hint, example = _tools_call_hint(params if params_present else None, names)
        base = _ENVELOPE_MESSAGE if envelope_failure else "Invalid request parameters"
    elif method == "prompts/get":
        if PROMPT_NAMES:
            example = {"name": PROMPT_NAMES[0], "arguments": {}}
            hint = (
                '"params.name" must name one of this server\'s prompts: '
                f"{', '.join(PROMPT_NAMES)}. Call prompts/list to see each "
                f"prompt's arguments, then retry. Example: {json.dumps(example)}."
            )
        else:
            example = dict(_EXAMPLE_TOOLS_LIST_REQUEST)
            hint = (
                "this server provides no prompts — prompts/list returns an "
                "empty list, so no prompts/get name is valid here. Call "
                "prompts/list to confirm, and use tools/list for this "
                f"server's tools. Example: {json.dumps(example)}."
            )
        base = original_message.strip()
    elif method == "resources/read":
        example = {"uri": RESOURCE_URIS[0]} if RESOURCE_URIS else {"uri": "<resource URI>"}
        valid = ", ".join(RESOURCE_URIS) if RESOURCE_URIS else "none"
        hint = (
            '"params.uri" must name a resource this server provides: '
            f"{valid}. Call resources/list to see valid URIs, then retry "
            f"with one of them. Example: {json.dumps(example)}."
        )
        base = original_message.strip()
    elif method == "initialize":
        example = dict(_EXAMPLE_INITIALIZE_PARAMS)
        hint = (
            'initialize requires "params" as a JSON object with "protocolVersion" '
            '(string), "capabilities" (object), and "clientInfo" (object with '
            f'"name" and "version"). Example: {json.dumps(example)}.'
        )
        base = _ENVELOPE_MESSAGE if envelope_failure else "Invalid request parameters"
    elif envelope_failure:
        example = dict(_EXAMPLE_TOOLS_LIST_REQUEST)
        hint = (
            "send one JSON object per request — batch arrays are not accepted. "
            'The object needs "jsonrpc": "2.0", a "method" string, an "id", '
            f'and "params" as a JSON object when the method takes params. '
            f"Example: {json.dumps(example)}."
        )
        base = _ENVELOPE_MESSAGE
    elif method is not None:
        example = {"jsonrpc": "2.0", "id": 1, "method": method, "params": {}}
        hint = (
            f'"{method}" requires "params" as a JSON object matching the '
            'method\'s schema (omit "params" entirely if the method takes '
            f"none). Example: {json.dumps(example)}."
        )
        base = "Invalid request parameters"
    else:
        example = dict(_EXAMPLE_TOOLS_LIST_REQUEST)
        hint = (
            'send a single JSON-RPC 2.0 request object with "params" as a JSON '
            f"object matching the method's schema. Example: {json.dumps(example)}."
        )
        base = "Invalid request parameters"

    # Keep a bare original short message verbatim where it is not an
    # envelope failure; raw validation dumps are replaced by the short
    # wording above so no library internals reach the client.
    if not envelope_failure and original_message.strip() in _BARE_TRANSPORT_MESSAGES:
        base = original_message.strip()
    data: dict = {"hint": hint, "example": example}
    return hinted(base, hint), data


class ErrorHintsMiddleware(Middleware):
    """Ensure every tool error result carries actionable guidance.

    Errors are returned as error results (text + structured ``error``
    object) rather than raised, so both forms reach the client. The
    text is unchanged in substance from the raised form: what was
    wrong, a ``Hint:`` with the valid call shape, and an example.
    """

    def __init__(self, tool_names: tuple[str, ...]) -> None:
        self._tool_names = tool_names

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        name = context.message.name
        try:
            return await call_next(context)
        except ValidationError as exc:
            problems, structured = _validation_problems(name, exc)
            usage = TOOL_USAGE.get(name, "")
            text = f"Invalid arguments for tool '{name}': " + "; ".join(problems) + "."
            if usage:
                text = hinted(text, usage)
            return error_result(name, "invalid_arguments", text, usage, structured)
        except NotFoundError:
            text = unknown_tool_message(name, self._tool_names)
            hint = text.split("Hint: ", 1)[1] if "Hint: " in text else text
            return error_result(name, "unknown_tool", text, hint)
        except ToolError as exc:
            message = str(exc)
            usage = TOOL_USAGE.get(name, "")
            if "Hint:" in message:
                text = message
                hint = message.split("Hint: ", 1)[1]
            elif usage:
                text = hinted(message, usage)
                hint = usage
            else:
                raise
            return error_result(name, "tool_error", text, hint)
