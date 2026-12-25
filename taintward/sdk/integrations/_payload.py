"""Structure-aware redaction for LLM request payloads.

``redact_payload`` walks any dict/list/str. An LLM request also carries
protocol fields (roles, ids, tool call ids, base64 image data) that must reach
the provider unchanged or the request breaks. This walker skips those keys and
sends every other string through ``redact_payload``. Detection and redaction
stay in ``taintward.sdk.detect`` / ``taintward.sdk.redact``.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from taintward.sdk import _walk
from taintward.sdk.destinations import DEST_LLM, DEST_LOG
from taintward.sdk.integrations._parts import is_text_file, map_base64
from taintward.sdk.redact import redact_payload

# Protocol keys. Their value is protocol data when it is a plain value
# ("role": "user", "id": "call_1", "data": "<base64>"), never user content.
# Encrypted or signed by the provider, which refuses them when one character
# is different (reasoning, web search results). Detection finds something in
# them by chance.
SEALED_KEYS = frozenset({
    "encrypted_content", "encrypted_index", "encrypted_stdout", "thought_signature",
    "thoughtSignature", "fingerprint",
})
# Items with such a field that are data in all else: results of tools that the
# provider runs itself, and a program the model wrote. No tool argument is one.
SEALED_ITEMS = frozenset({
    "web_search_result", "encrypted_code_execution_result", "advisor_redacted_result", "program",
})
LEAF_KEYS = SEALED_KEYS | frozenset({
    "role", "type", "id", "call_id", "tool_call_id", "tool_use_id", "name",
    "model", "signature", "media_type", "data", "base64", "file_id", "status", "index",
    "finish_reason", "stop_reason", "mime_type", "mimeType", "detail", "format",
})
# Protocol keys whose whole value is kept, also when it is a dict or a list.
OPAQUE_KEYS = frozenset({
    "cache_control", "image_url", "input_audio", "file_data", "fileData", "response_format",
    "tool_choice",
    # LangChain and LlamaIndex with Gemini: the signature of each tool call
    "__gemini_function_call_thought_signatures__", "thought_signatures",
})
# Keys that hold free data when their value is a dict: the arguments of an
# earlier tool call and structured tool results. Inside them every key is
# the application's own ("name", "id", "data" are fields of a customer
# record there, not protocol), so nothing in them is skipped.
FREE_KEYS = frozenset({
    "input", "args", "arguments", "response", "output", "result", "parsed",
    "content", "artifact", "structured_content", "structuredContent",
    # request fields that are the application's own data: the variables of a
    # stored prompt and the metadata kept with a request
    "variables", "metadata",
})
# Every key that is kept as it is (not redacted as data).
STRUCTURAL_KEYS = LEAF_KEYS | OPAQUE_KEYS | {"source"}

# The values of "role" and "type" that mark a protocol part or message
# (OpenAI chat and responses, Anthropic, LangChain, the AI SDK). In a list
# under a free key, a dict whose role or type is anything else is the
# application's own record ({"role": "manager", "name": ..., "id": ...}),
# and all of it is redacted. A part type missing here is therefore redacted
# in full too: only values that look like personal data change in it.
PART_ROLES = frozenset({
    "user", "assistant", "system", "developer", "tool", "function", "model",
    "human", "ai", "chat",
})
PART_TYPES = frozenset({
    # content parts
    "text", "image", "image_url", "file", "document", "audio", "video", "input_audio",
    "input_text", "input_image", "input_file", "output_text", "refusal",
    "summary_text", "reasoning_text", "text-plain", "search_result", "citation",
    "container_upload", "source", "non_standard",
    # reasoning
    "thinking", "redacted_thinking", "reasoning", "redacted-reasoning",
    # tool calls and results
    "tool_use", "tool_result", "server_tool_use", "mcp_tool_use", "mcp_tool_result",
    "web_search_tool_result", "web_fetch_tool_result", "code_execution_tool_result",
    "bash_code_execution_tool_result", "text_editor_code_execution_tool_result",
    "tool_search_tool_result", "tool_reference",
    "tool_call", "tool_call_chunk", "invalid_tool_call", "server_tool_call",
    "server_tool_result", "tool-call", "tool-result", "tool-approval-request",
    "tool-approval-response", "function", "function_call", "function_call_output",
    "custom_tool_call", "custom_tool_call_output", "computer_call",
    "computer_call_output", "file_search_call", "web_search_call",
    "image_generation_call", "code_interpreter_call", "local_shell_call",
    "local_shell_call_output", "shell_call", "shell_call_output", "apply_patch_call",
    "apply_patch_call_output", "mcp_call", "mcp_list_tools", "mcp_approval_request",
    "mcp_approval_response", "tool_search_call", "tool_search_output", "program_output",
    "advisor_tool_result", "mcp_tool_listing", "additional_tools", "tool_addition",
    "tool_removal", "browser_state",
    # whole items and messages
    "message", "item_reference", "compaction", "compaction_trigger", "configuration_update", "human", "ai", "system", "tool",
    "chat", "AIMessageChunk", "HumanMessageChunk",
})


def get(obj: Any, name: str, default: Any = None) -> Any:
    """A field of a dict or of an SDK object."""
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def to_plain(obj: Any) -> Any:
    """Turn pydantic objects (e.g. a returned ``ChatCompletionMessage`` that the
    caller appended to ``messages``) into dicts so they can be walked."""
    dump = getattr(obj, "model_dump", None)
    if callable(dump) and not isinstance(obj, type):
        # warnings=False: a parse() answer types ``parsed`` as None in its
        # schema and pydantic would warn on every call.
        for kw in ({"exclude_none": True, "warnings": False}, {"exclude_none": True}, {}):
            try:
                return dump(**kw)
            except TypeError:
                continue
    return obj


def _redact_data_url(url: Any, destination: str, placeholders) -> Any:
    """A text file in a ``data:`` URL is read like text. Any other file, and
    an address, is kept."""
    if not isinstance(url, str) or url[:5].lower() != "data:":
        return url
    head, comma, body = url.partition(",")
    if not head.lower().endswith(";base64") or not is_text_file(head[5:]):
        return url
    return head + comma + map_base64(
        body, lambda text: redact_payload(text, destination, placeholders=placeholders))


def _redact_file(value: Mapping, destination: str, placeholders) -> Mapping:
    """A content part with a text file in it (``mime_type`` and the file as
    base64, the way LangChain writes it): the file is read like text."""
    if not is_text_file(value.get("mime_type") or value.get("media_type") or value.get("mimeType")):
        return value
    return _walk.rebuild_mapping(value, [
        (k, map_base64(v, lambda text: redact_payload(text, destination, placeholders=placeholders))
         if k in ("data", "base64") and isinstance(v, str) else v)
        for k, v in value.items()])


def _redact_source(value: Any, destination: str, placeholders) -> Any:
    """An Anthropic image or document ``source``. ``url``, ``file_id`` and
    base64 ``data`` are kept; the text of a plain text document and the
    blocks of a ``content`` document are user content."""
    value = to_plain(value)
    if not isinstance(value, Mapping):
        return redact_structure(value, destination, placeholders)
    text = value.get("type") == "text"
    return _walk.rebuild_mapping(value, [
        (k,
         redact_payload(v, destination, placeholders=placeholders) if k == "data" and text
         else redact_structure(v, destination, placeholders) if k == "content"
         else v)
        for k, v in value.items()])


def keep_sealed(value: Any, new: Any) -> Any:
    """``new`` (``value`` redacted in full) with the fields that the provider
    sealed as they were in ``value``: the results of a tool that it ran."""
    if isinstance(value, Mapping) and isinstance(new, Mapping):
        kind = value.get("type")
        if isinstance(kind, str) and kind in SEALED_ITEMS:
            sealed = {k: v for k, v in value.items() if k in SEALED_KEYS and isinstance(v, str)}
            return {**new, **sealed}
        return {k: keep_sealed(value[k], v) if k in value else v for k, v in new.items()}
    if isinstance(value, list) and isinstance(new, list) and len(value) == len(new):
        return [keep_sealed(a, b) for a, b in zip(value, new)]
    return new


def _redact_item_data(value: Any, destination: str, placeholders) -> Any:
    """An item that is not a protocol part: redacted in full, but for a field
    that the provider sealed (``SEALED_ITEMS``)."""
    kind = value.get("type") if isinstance(value, Mapping) else None
    if not isinstance(kind, str) or kind not in SEALED_ITEMS:
        return redact_payload(value, destination, placeholders=placeholders)
    sealed = {k: v for k, v in value.items() if k in SEALED_KEYS and isinstance(v, str)}
    rest = {k: v for k, v in value.items() if k not in sealed}
    return {**redact_payload(rest, destination, placeholders=placeholders), **sealed}


def _redact_item(key: Any, v: Any, destination: str, placeholders) -> Any:
    """The value of one key of a protocol dict."""
    if key in OPAQUE_KEYS:
        return _redact_data_url(v, destination, placeholders) if key == "file_data" else v
    if key == "source":
        return _redact_source(v, destination, placeholders)
    plain = to_plain(v)
    container = isinstance(plain, Mapping) or _walk.is_collection(plain)
    if key in LEAF_KEYS:
        # A protocol value is a string or a number. A dict or a list under
        # one of these names is the application's data.
        return redact_payload(plain, destination, placeholders=placeholders) if container else v
    if key in FREE_KEYS and isinstance(plain, Mapping):
        redact = _redact_item_data if key == "content" else redact_payload
        return redact(plain, destination, placeholders=placeholders)
    if key in FREE_KEYS and _walk.is_collection(plain):
        return _walk.rebuild_collection(plain, redact_parts(plain, destination, placeholders))
    return redact_structure(v, destination, placeholders)


def redact_parts(parts: Iterable[Any], destination: str, placeholders=None) -> list:
    """The items of a list under a free key: either protocol parts
    ([{"type": "text", ...}], [{"role": "user", ...}]) or the application's
    own records (a tool result given as a list of rows). A record has neither
    marker, and in it "name" and "id" are data."""
    return [_redact_item_data(to_plain(x), destination, placeholders) if _is_record(x)
            else redact_structure(x, destination, placeholders)
            for x in parts]


def _is_record(item: Any) -> bool:
    """A dict that is not a protocol part: its ``type`` is not a part type
    and its ``role`` is not a message role (or it has neither)."""
    item = to_plain(item)
    if not isinstance(item, Mapping):
        return False
    kind, role = item.get("type"), item.get("role")
    return not ((isinstance(kind, str) and kind in PART_TYPES)
                or (isinstance(role, str) and role in PART_ROLES))


def redact_structure(value: Any, destination: str, placeholders=None) -> Any:
    """Redact user content in an LLM payload, leaving protocol fields alone.

    Protocol fields are skipped only where the protocol puts them: a plain
    value under a protocol key (``LEAF_KEYS``) and the few whole values in
    ``OPAQUE_KEYS``. The arguments of an earlier tool call and structured
    tool results (a dict under one of ``FREE_KEYS``) are redacted in full.

    ``placeholders`` (a PlaceholderMap) switches the ``llm`` destination from
    masks to stable placeholders (see ``taintward.sdk.placeholders``)."""
    value = to_plain(value)
    if placeholders is not None and destination == DEST_LLM:
        placeholders.reserve(value)  # before any value gets a name
    if isinstance(value, str):
        return redact_payload(value, destination, placeholders=placeholders)
    if isinstance(value, Mapping):
        value = _redact_file(value, destination, placeholders)
        # Keys are data too ({"234-12-1234": ...}); protocol keys are kept.
        return _walk.rebuild_mapping(value, _walk.unique_keys(
            (k,
             k if k in STRUCTURAL_KEYS or not isinstance(k, str)
             else redact_payload(k, destination, placeholders=placeholders),
             _redact_item(k, v, destination, placeholders))
            for k, v in value.items()))
    if _walk.is_collection(value):
        return _walk.rebuild_collection(
            value, [redact_structure(v, destination, placeholders) for v in value])
    if _walk.is_scalar_leaf(value):
        return value
    # Numbers and other objects: redact_payload checks their str form.
    return redact_payload(value, destination, placeholders=placeholders)


def structure_redactor(placeholders):
    """A ``redact(value, destination)`` callable for GuardedCall that uses the
    placeholder map (or the plain masks when ``placeholders`` is None)."""
    if placeholders is None:
        return redact_structure
    return lambda value, destination: redact_structure(value, destination, placeholders)


def payload_redactor(placeholders):
    """Like ``structure_redactor`` but for tool arguments (``redact_payload``)."""
    if placeholders is None:
        return redact_payload
    return lambda value, destination: redact_payload(value, destination,
                                                     placeholders=placeholders)


def allow_masked_view(allow, placeholders=None):
    """Span ``input_view`` for a tool with an ``allow`` list.

    Allow-listed arguments reach the tool unredacted, but the span is a log
    sink, so the stored copy of those arguments is redacted for ``log``.
    Returns None (the default view) when nothing is allow-listed."""
    if not allow:
        return None

    def view(args, kwargs):
        return {"args": args, "kwargs": {
            k: (redact_payload(v, DEST_LOG, placeholders=placeholders) if k in allow else v)
            for k, v in kwargs.items()}}
    return view


def plain_view(out: Any) -> Any:
    """What to scan and store for a tool output (a message object -> its
    content). Unknown objects become their text so they are masked, never
    stored raw."""
    view = getattr(out, "content", out)
    if view is None or isinstance(view, (str, int, float, bool, dict, list, tuple)):
        return view
    return str(view)
