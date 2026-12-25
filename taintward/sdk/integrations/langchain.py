"""LangChain / LangGraph adapter.

``wrap_tools(tools, mapping)`` returns protected copies of LangChain tools
(``BaseTool``, ``StructuredTool``, ``@tool`` functions). ``protect_chat_model``
returns a protected copy of a chat model so every request it sends to the LLM
provider is redacted for the ``llm`` destination.

Why wrapping and not a callback handler: LangChain callbacks
(``on_tool_start``, ``on_chat_model_start``) only *observe* the input; they
cannot change what the tool or the provider receives. To redact before the
call we must sit in the call path.

How: the copy keeps every field of the original (name, description, args
schema, ``return_direct``, ``response_format``, callbacks, ...) and its class
becomes a small subclass of the original class that overrides only the entry
points (``run`` / ``arun`` for tools, ``invoke``, ``stream``, ``generate``, their
async versions and token counting for chat models). So ``isinstance`` checks, LangGraph's
``ToolNode`` and ``bind_tools`` keep working, and the original object is not
modified.

Placeholders (on by default): the model gets ``<PERSON_1>`` style
placeholders instead of masks, and the ``AIMessage`` it returns from
``invoke`` / ``ainvoke`` (text, ``tool_calls`` args, ``additional_kwargs`` with
the object of a structured answer) is restored to the real values, and so are
the messages in the result of ``generate`` / ``agenerate``. ``stream`` /
``astream`` hand out restored copies of the chunks: text (also content blocks),
tool call chunk arguments and ``additional_kwargs`` tool calls. A placeholder
split across chunks is restored whole; text held back for that is added to the
last chunk. LangChain's callbacks and its cache get the placeholders. Text in
the settings of the model object or of a call (``user``, ``model_kwargs``,
``extra_body``, ..., see ``_settings.py``) is redacted too. A wrapped
tool restores any placeholder still in its input from the run's map, then the
normal destination gate runs on the real values (internal: reversible token,
external/log/rag: mask, ``allow`` arguments: real value).

Embeddings and vector stores (destination ``rag``, masks, see ``_embed.py``):
``protect_embeddings`` returns a protected copy of an ``Embeddings`` model
(``embed_documents``, ``embed_query`` and their async versions send masked
text). ``protect_vectorstore`` returns a protected copy of a ``VectorStore``
whose ``add_texts`` / ``add_documents`` (and async versions) mask the text
and metadata before they are embedded and stored. Give the store a
protected embeddings model too, so search queries are masked before they
are embedded.
"""

from __future__ import annotations

import contextlib
import contextvars
from typing import Any, ClassVar, Iterable, Iterator, Mapping

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import (
    AIMessage,
    AIMessageChunk,
    BaseMessage,
    HumanMessage,
    SystemMessage,
)
from langchain_core.messages.ai import add_ai_message_chunks
from langchain_core.outputs import LLMResult
from langchain_core.prompt_values import ChatPromptValue
from langchain_core.tools import BaseTool

from taintward.sdk import placeholders as ph
from taintward.sdk.destinations import DEST_LLM
from taintward.sdk.instrumentation import GuardedCall
from taintward.sdk.integrations import ToolPolicy, Ward, _resolve
from taintward.sdk.integrations import _history as hist
from taintward.sdk.integrations._common import COUNT, llm_call
from taintward.sdk.integrations._payload import (
    allow_masked_view,
    payload_redactor,
    redact_structure,
)
from taintward.sdk.integrations._payload import plain_view as _plain_view
from taintward.sdk.integrations._settings import Settings
from taintward.sdk.integrations._stream import (
    Guard,
    Pieces,
    StreamCall,
    async_items,
    clone,
    sync_items,
)
from taintward.sdk.redact import redact_payload

_POLICY_ATTR = "__taintward_policy__"


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------


def _split_input(tool: BaseTool, tool_input: dict) -> tuple[dict, dict]:
    """Split a dict input into model-visible args and injected args (state,
    runtime, tool call id, callbacks). Only the visible args are user data;
    injected ones are framework objects and are passed through untouched."""
    try:
        visible = tool._filter_injected_args(tool_input)
    except Exception:
        visible = dict(tool_input)
    injected = {k: v for k, v in tool_input.items() if k not in visible}
    return visible, injected


def _guard(tool: BaseTool, tool_input: Any, ward: Ward):
    """Build the GuardedCall for one tool run plus a function that rebuilds the
    tool input from the redacted values.

    With a run placeholder map, placeholders in the input are first swapped
    for the real values, so the gate (taint label, redaction, ``allow``) sees
    exactly what the tool would get without placeholders. The gate also
    redacts every value the map knows, even where the detector misses it."""
    policy: ToolPolicy = getattr(type(tool), _POLICY_ATTR)
    pmap = ward.placeholder_map()
    restore = pmap.restore if pmap is not None else (lambda v: v)
    common = dict(
        destination=policy.destination,
        jurisdiction=policy.jurisdiction,
        tracer=ward.tracer,
        passthrough=policy.allow,
        redact=payload_redactor(pmap),
        input_view=allow_masked_view(policy.allow, pmap),
        attributes={
            "gen_ai.tool.name": tool.name,
            "gen_ai.operation.name": "execute_tool",
            "taintward.framework": "langchain",
        },
    )
    # A raw ToolCall dict passed straight to run(): redact its "args".
    if isinstance(tool_input, dict) and tool_input.get("type") == "tool_call":
        visible, injected = _split_input(tool, dict(tool_input.get("args") or {}))
        call = GuardedCall(tool.name, kwargs=restore(visible), **common)
        return call, lambda c: {**tool_input, "args": {**injected, **c.kwargs}}
    if isinstance(tool_input, dict):
        visible, injected = _split_input(tool, tool_input)
        call = GuardedCall(tool.name, kwargs=restore(visible), **common)
        return call, lambda c: {**injected, **c.kwargs}
    call = GuardedCall(tool.name, args=[restore(tool_input)], **common)
    return call, lambda c: c.args[0]


_TOOL_CLASSES: dict[tuple[type, ToolPolicy, int], type] = {}


def _protected_tool_class(base: type, policy: ToolPolicy, ward: Ward) -> type:
    key = (base, policy, id(ward))
    if key in _TOOL_CLASSES:
        return _TOOL_CLASSES[key]

    class Protected(base):  # type: ignore[misc, valid-type]
        __taintward_policy__: ClassVar[ToolPolicy] = policy

        def run(self, tool_input, *args, **kwargs):
            call, rebuild = _guard(self, tool_input, ward)
            with call:
                out = super().run(rebuild(call), *args, **kwargs)
                call.record_result(out, view=_plain_view(out))
            return out

        async def arun(self, tool_input, *args, **kwargs):
            call, rebuild = _guard(self, tool_input, ward)
            with call:
                out = await super().arun(rebuild(call), *args, **kwargs)
                call.record_result(out, view=_plain_view(out))
            return out

    Protected.__name__ = f"Protected{base.__name__}"
    Protected.__qualname__ = Protected.__name__
    _TOOL_CLASSES[key] = Protected
    return Protected


def wrap_tool(tool: BaseTool, mapping: Mapping[str, Any] | None = None, *,
              ward: Ward | None = None) -> BaseTool:
    """Return a protected copy of one LangChain tool (the original is unchanged)."""
    if not isinstance(tool, BaseTool):
        raise TypeError(f"expected a langchain BaseTool, got {type(tool).__name__}")
    w = _resolve(ward, mapping)
    base = type(tool)
    if getattr(base, _POLICY_ATTR, None) is not None:
        base = base.__mro__[1]  # already protected: re-wrap from the original class
    cls = _protected_tool_class(base, w.policy_for(tool.name), w)
    copy = tool.model_copy()
    copy.__class__ = cls
    return copy


def wrap_tools(tools: Iterable[BaseTool], mapping: Mapping[str, Any] | None = None, *,
               ward: Ward | None = None) -> list[BaseTool]:
    """Protect a list of LangChain tools.

    ``mapping`` (tool name -> destination) is merged over the map given to
    ``init()``; tools in neither get the default destination (external).
    """
    w = _resolve(ward, mapping)
    return [wrap_tool(t, ward=w) for t in tools]


# ---------------------------------------------------------------------------
# Chat models (the LLM is an egress sink)
# ---------------------------------------------------------------------------


def _parts(msg: Any) -> list:
    """The content blocks of an answer as dicts. The arguments of a call are
    in ``tool_calls`` too (provider packages send those): here as ``args``."""
    if not isinstance(msg, AIMessage) or not isinstance(msg.content, list):
        return []
    args = {tc["id"]: tc["args"] for tc in msg.tool_calls if tc.get("id")}
    blocks: list[dict] = [{"type": "text", "text": b} if isinstance(b, str) else b for b in msg.content]
    return [{**b, "args": args[b["id"]]} if b.get("id") in args else b for b in blocks]


def _items(messages: Iterable[BaseMessage]) -> Iterator[dict]:
    """The content blocks. LangChain can keep one of the provider, or some of
    its fields, inside another."""
    for msg in messages:
        for block in [*(msg.content if isinstance(msg.content, list) else ()), msg.additional_kwargs.get("reasoning")]:
            if isinstance(block, dict):
                yield block
                yield from (inner for k in ("extras", "value") if isinstance(inner := block.get(k), dict))


def _redact_blocks(blocks: list, destination: str, placeholders, own: hist.Own) -> list:
    rest = [b if i not in own else "" if isinstance(b, str) else hist.without(b, own[i])
            for i, b in enumerate(blocks)]
    out = redact_structure(rest, destination, placeholders)
    for i, fields in own.items():
        out[i] = fields["text"] if isinstance(blocks[i], str) else {
            **out[i], **{k: v for k, v in fields.items() if k in blocks[i]}}
    return out


def redact_message(msg: BaseMessage, destination: str = DEST_LLM, *,
                   placeholders=None, own: hist.Own | None = None) -> BaseMessage:
    """A copy of ``msg`` with user content, tool call args and extra kwargs
    redacted for ``destination`` (``placeholders``: see ``taintward.sdk.placeholders``).
    ``own``: content blocks that go back as the model wrote them (see ``_history``)."""
    own = own or {}
    update: dict[str, Any] = {}
    content = msg.content
    if isinstance(content, str):
        new = redact_payload(content, destination, placeholders=placeholders)
    else:
        new = _redact_blocks(content, destination, placeholders, own)
    if new != content:
        update["content"] = new
    tool_calls = getattr(msg, "tool_calls", None)
    if tool_calls:
        blocks: Any = content
        written = {blocks[i]["id"]: fields["args"] for i, fields in own.items() if "args" in fields}
        update["tool_calls"] = [
            {**tc, "args": written[tc["id"]] if tc.get("id") in written else redact_payload(
                tc.get("args", {}), destination, placeholders=placeholders)}
            for tc in tool_calls
        ]
    invalid = getattr(msg, "invalid_tool_calls", None)
    if invalid:
        update["invalid_tool_calls"] = [redact_structure(tc, destination, placeholders)
                                        for tc in invalid]
    if msg.additional_kwargs:
        update["additional_kwargs"] = redact_structure(msg.additional_kwargs, destination,
                                                       placeholders)
    return msg.model_copy(update=update) if update else msg


def _restore_extra(extra: dict, placeholders) -> dict:
    """``additional_kwargs``. ``parsed``: the object of a structured answer."""
    new = placeholders.restore(extra)
    if extra.get("parsed") is not None:
        new["parsed"] = placeholders.restore_inplace(clone(extra["parsed"]))
    return new


def restore_message(msg: Any, placeholders) -> Any:
    """A copy of a model's message with placeholders swapped back to the real
    values (text, tool call args, invalid tool calls, extra kwargs)."""
    if placeholders is None or not placeholders.can_restore() or not isinstance(msg, BaseMessage):
        return msg
    update: dict[str, Any] = {}
    content = placeholders.restore(msg.content)
    if content != msg.content:
        update["content"] = content
    for field in ("tool_calls", "invalid_tool_calls", "tool_call_chunks"):
        value = getattr(msg, field, None)
        if value:
            new = placeholders.restore(value)
            if new != value:
                update[field] = new
    if msg.additional_kwargs:
        new = _restore_extra(msg.additional_kwargs, placeholders)
        if new != msg.additional_kwargs:
            update["additional_kwargs"] = new
    return msg.model_copy(update=update) if update else msg


def _message_view(msg: BaseMessage) -> dict:
    view: dict[str, Any] = {"role": msg.type, "content": msg.content}
    calls = getattr(msg, "tool_calls", None)  # only AIMessage has it
    if calls:
        view["tool_calls"] = calls
    return view


def _data(msg: BaseMessage, parts: list) -> dict:
    """What ``redact_message`` reads, as plain data without ``parts``."""
    ids = {p.get("id") for p in parts if "args" in p}
    return {"role": msg.type, "content": None if parts else msg.content,
            "tool_calls": [tc for tc in getattr(msg, "tool_calls", None) or [] if tc.get("id") not in ids],
            "invalid_tool_calls": getattr(msg, "invalid_tool_calls", None) or [],
            "additional_kwargs": msg.additional_kwargs}


def _turn(msg: BaseMessage, destination: str) -> hist.Turn:
    parts = _parts(msg)
    answer = isinstance(msg, AIMessage)
    return hist.Turn(
        _data(msg, parts),
        lambda placeholders, own: redact_message(msg, destination, placeholders=placeholders, own=own),
        parts, answer=answer, closed=answer and hist.results_alone(parts),
        note=not isinstance(msg, SystemMessage), view=lambda sent: _data(sent, []),
        results=msg.type in ("tool", "function") or not answer and hist.has_results(msg))


def _model_name(model: BaseChatModel) -> str:
    for attr in ("model_name", "model", "model_id"):
        v = getattr(model, attr, None)
        if isinstance(v, str) and v:
            return v
    try:
        return model._llm_type
    except Exception:
        return type(model).__name__


# The messages of the request that is on its way, a list of them for each
# answer. LangChain's methods call each other: one that gets these messages
# passes them on. Others are a request of their own, from a callback for example.
_SENDING: contextvars.ContextVar[list | None] = contextvars.ContextVar("taintward_lc_sending", default=None)
# Set while tokens are counted.
_COUNTING: contextvars.ContextVar[bool] = contextvars.ContextVar("taintward_lc_counting", default=False)


@contextlib.contextmanager
def _sending(lists: list) -> Iterator[None]:
    token = _SENDING.set(lists)
    try:
        yield
    finally:
        _SENDING.reset(token)


def _is_sent(lists: list) -> bool:
    return lists == _SENDING.get()


def _settings(model: BaseChatModel, kwargs: Mapping[str, Any]) -> Settings:
    # LangChain keeps the metadata for its own callbacks.
    return Settings(model, {k: v for k, v in kwargs.items() if k != "metadata"}, but=("metadata",))


def _last_id(messages: list[BaseMessage]) -> str | None:
    ids = (m.response_metadata.get("id") for m in reversed(messages) if isinstance(m, AIMessage))
    return next(filter(None, ids), None)


def _llm_call(settings: Settings, messages: list[BaseMessage], ward: Ward, *, counts: bool = False) -> GuardedCall:
    """The gate for one request. ``counts``: its tokens are only counted."""
    model = settings.llm
    name = _model_name(model)
    history = hist.history_for(
        ward, name, to=model._llm_type, settings=settings.fields(), parts=_items(messages),
        seen=_last_id(messages) if getattr(model, "use_previous_response_id", False) else None, counts=counts)

    request = hist.Request({**settings.texts, "messages": [_turn(m, DEST_LLM) for m in messages]}, history)

    def view(sent: dict) -> Any:
        shown = request.view(sent)
        shown["messages"] = [_message_view(m) for m in shown["messages"]]
        return shown if settings.texts else shown["messages"]

    call = llm_call(ward, name, "langchain", model._llm_type, {**settings.texts, "messages": messages},
                    history.pmap, redact=request.redact, view=view, operation=COUNT if counts else "chat")
    call.history = history
    return call


def with_instruction(messages: list[BaseMessage], history: hist.History,
                     ward: Ward) -> list[BaseMessage]:
    """The redacted messages plus one line that asks the model to copy the
    placeholders exactly (``ward.placeholder_instruction``)."""
    found = history.line(ward)
    if found is None:
        return messages
    line, place = found
    if place is not None:
        return [*messages[:place + 1], HumanMessage(ph.note_for(line)), *messages[place + 1:]]
    first = messages[0] if messages else None
    if isinstance(first, SystemMessage) and isinstance(first.content, str):
        return [first.model_copy(update={"content": f"{first.content}\n\n{line}"}),
                *messages[1:]]
    return [SystemMessage(line), *messages]


def _send(call: GuardedCall, settings: Settings, ward: Ward) -> list[BaseMessage]:
    settings.apply(call.kwargs)
    messages = call.kwargs["messages"]
    send = with_instruction(messages, call.history, ward)
    if send is not messages:
        call.span.set_attribute("taintward.placeholders.instruction", True)
    return send


def _finish(call: GuardedCall, out: Any, ward: Ward) -> Any:
    """Record the answer, check it and restore it."""
    pmap = call.history.pmap
    view = _message_view(out) if isinstance(out, BaseMessage) else out
    call.record_result(out, view=view)  # placeholder version
    if pmap is not None and pmap.can_restore():
        hist.check_answer(pmap, view, span=call.span, strict=getattr(ward, "placeholder_strict", False))
    return _restore(call.history, out)


def _restore(history: hist.History, wrote: Any) -> Any:
    """The answer for the application. Later requests can go on from it."""
    gave = restore_message(wrote, history.pmap)
    if isinstance(wrote, BaseMessage):
        _remember(history, [wrote], wrote, gave)
    return gave


def _remember(history: hist.History, pieces: list, wrote: Any, gave: Any) -> None:
    """``pieces``: the chunks of a stream, or the answer."""
    parts = _parts(wrote)
    if hist.has_signed(parts):
        history.remember(parts, _parts(gave))
    meta = {k: v for piece in pieces for k, v in piece.response_metadata.items()}
    history.answered(hist.response_id(meta), _items(pieces))


# Fields of a content block that hold streamed text, and how to restore them.
_BLOCK_FIELDS = {"text": "text", "thinking": "exact", "reasoning": "exact",
                 "partial_json": "json", "args": "json"}


class _Chunks:
    """Stream handler for ``AIMessageChunk`` objects."""

    def __init__(self, history: hist.History) -> None:
        self.history = history
        self.p = Pieces(history.pmap)
        self.pmap = self.p.pmap
        self.block_types: dict = {}
        self.names: dict = {}
        self.whole: list = []  # full messages (a model that cannot stream)
        self.closed = False
        # The chunks as the model wrote them, and as the application gets them
        self.wrote: list[AIMessageChunk] = []
        self.gave: list[AIMessageChunk] = []

    # -- one chunk ------------------------------------------------------------
    def _content(self, content: Any) -> Any:
        if isinstance(content, str):
            return self.p.push(("text",), content)
        if not isinstance(content, list):
            return content
        out, changed = [], False
        for pos, block in enumerate(content):
            new = block
            if isinstance(block, str):
                new = self.p.push(("text",), block)
            elif isinstance(block, dict):
                idx = block.get("index", pos)
                self.block_types.setdefault(idx, block.get("type"))
                for field, mode in _BLOCK_FIELDS.items():
                    v = block.get(field)
                    if isinstance(v, str) and v:
                        r = self.p.push(("block", idx, field), v, mode)
                        if r != v:
                            new = {**new, field: r}
            changed |= new is not block
            out.append(new)
        return out if changed else content

    def _tool_chunks(self, chunks: list) -> list:
        out, changed = [], False
        for pos, tc in enumerate(chunks):
            idx = tc.get("index")
            idx = pos if idx is None else idx
            if tc.get("name"):
                self.names[idx] = tc["name"]
            args = tc.get("args")
            new = tc
            if isinstance(args, str) and args:
                r = self.p.push(("tool", idx), args, "json")
                if r != args:
                    new = {**tc, "args": r}
            else:
                self.p.touch(("tool", idx))
            changed |= new is not tc
            out.append(new)
        return out if changed else chunks

    def _kwargs(self, ak: dict) -> dict:
        if not ak:
            return ak
        new = dict(ak)
        changed = False
        calls = ak.get("tool_calls")
        if isinstance(calls, list):
            fixed = []
            for pos, tc in enumerate(calls):
                fn = tc.get("function") if isinstance(tc, dict) else None
                args = fn.get("arguments") if isinstance(fn, dict) else None
                if isinstance(fn, dict) and isinstance(args, str) and args:
                    idx = tc.get("index", pos)
                    r = self.p.push(("ak_tool", idx), args, "json")
                    if r != args:
                        tc = {**tc, "function": {**fn, "arguments": r}}
                        changed = True
                fixed.append(tc)
            new["tool_calls"] = fixed
        fc = ak.get("function_call")
        if isinstance(fc, dict) and isinstance(fc.get("arguments"), str) and fc["arguments"]:
            r = self.p.push(("ak_fc",), fc["arguments"], "json")
            if r != fc["arguments"]:
                new["function_call"] = {**fc, "arguments": r}
                changed = True
        rc = ak.get("reasoning_content")
        if isinstance(rc, str) and rc:
            r = self.p.push(("ak_reasoning",), rc)
            if r != rc:
                new["reasoning_content"] = r
                changed = True
        if ak.get("parsed") is not None and self.pmap is not None:
            new["parsed"] = _restore_extra({"parsed": ak["parsed"]}, self.pmap)["parsed"]
            changed = True
        return new if changed else ak

    # -- held text --------------------------------------------------------------
    def _add_held(self, content: Any, tool_chunks: list, ak: dict) -> tuple:
        """Add every held end to one chunk's fields."""
        for key in self.p.holding():
            rest = self.p.flush(key)
            if not rest:
                continue
            kind = key[0]
            if kind == "text":
                content = content + rest if isinstance(content, str) else [*content, rest]
            elif kind == "block":
                block = {"type": self.block_types.get(key[1]) or "text", key[2]: rest,
                         "index": key[1]}
                content = [*_as_list(content), block]
            elif kind == "tool":
                tool_chunks = [*tool_chunks, {"name": None, "args": rest, "id": None,
                                              "index": key[1], "type": "tool_call_chunk"}]
            elif kind == "ak_tool":
                ak = {**ak, "tool_calls": [*(ak.get("tool_calls") or []),
                                           {"index": key[1], "function": {"arguments": rest}}]}
            elif kind == "ak_fc":
                ak = {**ak, "function_call": {"arguments": rest}}
            elif kind == "ak_reasoning":
                ak = {**ak, "reasoning_content": rest}
        return content, tool_chunks, ak

    def item(self, chunk: Any) -> list:
        if not isinstance(chunk, AIMessageChunk):
            if isinstance(chunk, BaseMessage):
                self.whole.append(chunk)
                return [_restore(self.history, chunk)]
            return [chunk]
        self.wrote.append(chunk)
        content = self._content(chunk.content)
        tool_chunks = self._tool_chunks(chunk.tool_call_chunks)
        ak = self._kwargs(chunk.additional_kwargs)
        if chunk.chunk_position == "last":
            content, tool_chunks, ak = self._add_held(content, tool_chunks, ak)
            self.closed = True
        if (content is chunk.content and tool_chunks is chunk.tool_call_chunks
                and ak is chunk.additional_kwargs):
            new = chunk
        else:
            new = _rebuild_chunk(chunk, content, tool_chunks, ak)
        self.gave.append(new)
        return [new]

    def end(self) -> list:
        out = []
        if self.p.holding():
            content, tool_chunks, ak = self._add_held("", [], {})
            out = [AIMessageChunk(content=content, tool_call_chunks=tool_chunks,
                                  additional_kwargs=ak)]
        if self.wrote:
            signed = any(isinstance(c.content, list) and hist.has_signed(c.content) for c in self.wrote)
            whole = (add_ai_message_chunks(*self.wrote), add_ai_message_chunks(*self.gave, *out)) if signed else (
                None, None)
            _remember(self.history, self.wrote, *whole)
        return out

    def view(self) -> Any:
        """The answer as the model wrote it."""
        if self.whole:
            return [_message_view(m) for m in self.whole]
        keys = self.p.keys()
        text = self.p.raw(("text",)) or ""
        blocks = [{"type": self.block_types.get(k[1]) or "text", k[2]: self.p.raw(k)}
                  for k in keys if k[0] == "block"]
        view: dict[str, Any] = {"role": "ai", "content": blocks if blocks and not text else text}
        if blocks and text:
            view["blocks"] = blocks
        tools = sorted((k[1] for k in keys if k[0] == "tool"), key=str)
        if tools:
            view["tool_calls"] = [{"name": self.names.get(i), "args": self.p.raw(("tool", i))}
                                  for i in tools]
        extra = {k[0]: self.p.raw(k) for k in keys if k[0].startswith("ak_")}
        if extra:
            view["additional_kwargs"] = extra
        return view


def _as_list(content: Any) -> list:
    if isinstance(content, str):
        return [content] if content else []
    return list(content)


def _rebuild_chunk(chunk: AIMessageChunk, content: Any, tool_chunks: list,
                   ak: dict) -> AIMessageChunk:
    """A new chunk with these fields; its parsed ``tool_calls`` are made
    again from ``tool_chunks`` (the constructor does that)."""
    data = {name: getattr(chunk, name) for name in type(chunk).model_fields}
    data.pop("tool_calls", None)
    data.pop("invalid_tool_calls", None)
    data.update(content=content, tool_call_chunks=tool_chunks, additional_kwargs=ak)
    return type(chunk)(**data)


def _open(settings: Settings, messages: list[BaseMessage], ward: Ward) -> tuple[StreamCall, list[BaseMessage]]:
    """Start one request: its span, with a context of its own, and the
    redacted messages."""
    call = _llm_call(settings, messages, ward)
    sc = StreamCall(call, ward, call.history.pmap)
    sc.enter()
    try:
        send = _send(call, settings, ward)
    except BaseException as e:
        sc.end(None, exc=e, check=False)
        raise
    sc.run(_SENDING.set, [send])
    return sc, send


class _Requests:
    """The message lists of ``generate``. Each is a request."""

    def __init__(self, settings: Settings, lists: Iterable[list[BaseMessage]], ward: Ward) -> None:
        self.opened: list[StreamCall] = []
        self.messages: list[list[BaseMessage]] = []
        with self._ends_on_error():
            for messages in lists:
                sc, send = _open(settings, messages, ward)
                self.opened.append(sc)
                self.messages.append(send)

    @contextlib.contextmanager
    def _ends_on_error(self) -> Iterator[None]:
        try:
            yield
        except BaseException as e:
            for sc in self.opened:
                sc.end(None, exc=e, check=False)
            raise

    @contextlib.contextmanager
    def sending(self) -> Iterator[list]:
        with self._ends_on_error(), _sending(self.messages):
            yield self.messages

    def done(self, out: LLMResult) -> LLMResult:
        """A restored copy. LangChain's callbacks and its cache have ``out``."""
        errors, gave = [], []
        for sc, answers in zip(self.opened, out.generations):
            errors.append(sc.end([_message_view(answer.message) for answer in answers]))  # type: ignore[union-attr]
            gave.append([self._restored(answer, sc.call.history) for answer in answers])
        for error in filter(None, errors):
            raise error
        return out.model_copy(update={"generations": gave})

    @staticmethod
    def _restored(answer: Any, history: hist.History) -> Any:
        message, pmap = _restore(history, answer.message), history.pmap
        return answer if message is answer.message else answer.model_copy(
            update={"message": message, "text": pmap.restore_text(answer.text)})


_MODEL_CLASSES: dict[tuple[type, int], type] = {}


def _protected_model_class(base: type, ward: Ward) -> type:
    key = (base, id(ward))
    if key in _MODEL_CLASSES:
        return _MODEL_CLASSES[key]

    @contextlib.contextmanager
    def counted(model, messages):
        token = _COUNTING.set(True)
        try:
            with _llm_call(_settings(model, {}), messages, ward, counts=True) as call:
                yield call.kwargs["messages"]
        finally:
            _COUNTING.reset(token)

    class Protected(base):  # type: ignore[misc, valid-type]
        __taintward_ward__: ClassVar[Ward] = ward

        def _taintward_messages(self, input):
            return super()._convert_input(input).to_messages()

        def _taintward_send(self, input, kwargs):
            """The request for a method whose answer keeps the placeholders."""
            request = _settings(self, kwargs)
            with _llm_call(request, self._taintward_messages(input), ward) as call:
                return request, _send(call, request, ward)

        def _convert_input(self, input):  # for a method that is not here
            prompt = super()._convert_input(input)
            return prompt if _is_sent([prompt.to_messages()]) else ChatPromptValue(
                messages=self._taintward_send(prompt, {})[1])

        def stream(self, input, config=None, *, stop=None, **kwargs):
            request = _settings(self, kwargs)
            sc, send = _open(request, self._taintward_messages(input), ward)
            try:
                inner = super(Protected, request.llm).stream(
                    ChatPromptValue(messages=send), config, stop=stop, **request.kwargs)
            except BaseException as e:
                sc.end(None, exc=e, check=False)
                raise
            guard = Guard(sc, _Chunks(sc.call.history))
            return sync_items(guard, lambda: sc.run(next, inner),
                              on_close=lambda: sc.run(inner.close))

        def astream(self, input, config=None, *, stop=None, **kwargs):
            request = _settings(self, kwargs)
            sc, send = _open(request, self._taintward_messages(input), ward)
            try:
                inner = super(Protected, request.llm).astream(
                    ChatPromptValue(messages=send), config, stop=stop, **request.kwargs)
            except BaseException as e:
                sc.end(None, exc=e, check=False)
                raise
            guard = Guard(sc, _Chunks(sc.call.history))
            return async_items(guard, lambda: sc.arun(inner.__anext__()),
                               on_close=lambda: sc.arun(inner.aclose()))

        def stream_events(self, input, config=None, *, version="v2", **kwargs):
            if version != "v3":  # by way of ``astream``
                return super().stream_events(input, config, version=version, **kwargs)
            request, send = self._taintward_send(input, kwargs)
            with _sending([send]):
                return super(Protected, request.llm).stream_events(
                    ChatPromptValue(messages=send), config, version=version, **request.kwargs)

        def astream_events(self, input, config=None, *, version="v2", **kwargs):
            if version != "v3":
                return super().astream_events(input, config, version=version, **kwargs)
            request, send = self._taintward_send(input, kwargs)

            async def start():
                with _sending([send]):
                    return await super(Protected, request.llm).astream_events(
                        ChatPromptValue(messages=send), config, version=version, **request.kwargs)
            return start()

        def invoke(self, input, config=None, **kwargs):
            messages = self._taintward_messages(input)
            if _is_sent([messages]):  # by a stream of a model that has none
                return super().invoke(input, config, **kwargs)
            request = _settings(self, kwargs)
            with _llm_call(request, messages, ward) as call:
                send = _send(call, request, ward)
                with _sending([send]):
                    out = super(Protected, request.llm).invoke(
                        ChatPromptValue(messages=send), config, **request.kwargs)
                return _finish(call, out, ward)

        async def ainvoke(self, input, config=None, **kwargs):
            messages = self._taintward_messages(input)
            if _is_sent([messages]):
                return await super().ainvoke(input, config, **kwargs)
            request = _settings(self, kwargs)
            with _llm_call(request, messages, ward) as call:
                send = _send(call, request, ward)
                with _sending([send]):
                    out = await super(Protected, request.llm).ainvoke(
                        ChatPromptValue(messages=send), config, **request.kwargs)
                return _finish(call, out, ward)

        def generate(self, messages, *args, **kwargs):
            if _is_sent(messages):  # by ``invoke``
                return super().generate(messages, *args, **kwargs)
            request = _settings(self, kwargs)
            requests = _Requests(request, messages, ward)
            with requests.sending() as send:
                out = super(Protected, request.llm).generate(send, *args, **{**kwargs, **request.kwargs})
            return requests.done(out)

        async def agenerate(self, messages, *args, **kwargs):
            if _is_sent(messages):
                return await super().agenerate(messages, *args, **kwargs)
            request = _settings(self, kwargs)
            requests = _Requests(request, messages, ward)
            with requests.sending() as send:
                out = await super(Protected, request.llm).agenerate(send, *args, **{**kwargs, **request.kwargs})
            return requests.done(out)

        def get_num_tokens_from_messages(self, messages, *args, **kwargs):
            if _COUNTING.get():
                return super().get_num_tokens_from_messages(messages, *args, **kwargs)
            with counted(self, list(messages)) as send:
                return super().get_num_tokens_from_messages(send, *args, **kwargs)

        def get_num_tokens(self, text, *args, **kwargs):
            if _COUNTING.get():
                return super().get_num_tokens(text, *args, **kwargs)
            with counted(self, [HumanMessage(text)]) as send:
                return super().get_num_tokens(send[0].content, *args, **kwargs)

        def get_token_ids(self, text, *args, **kwargs):
            if _COUNTING.get():
                return super().get_token_ids(text, *args, **kwargs)
            with counted(self, [HumanMessage(text)]) as send:
                return super().get_token_ids(send[0].content, *args, **kwargs)

    Protected.__name__ = f"Protected{base.__name__}"
    Protected.__qualname__ = Protected.__name__
    _MODEL_CLASSES[key] = Protected
    return Protected


def protect_chat_model(model: BaseChatModel, *, ward: Ward | None = None) -> BaseChatModel:
    """Return a protected copy of a LangChain chat model.

    Every request (user text, tool results, earlier tool call args) is
    redacted for the ``llm`` destination before it reaches the provider, and
    a ``chat <model>`` span with ``taintward.destination=llm`` is recorded.
    ``bind_tools`` / ``with_config`` on the copy keep the protection.
    """
    if not isinstance(model, BaseChatModel):
        raise TypeError(f"expected a langchain BaseChatModel, got {type(model).__name__}")
    w = ward or _resolve(None, None)
    base = type(model)
    if getattr(base, "__taintward_ward__", None) is not None:
        base = base.__mro__[1]
    copy = model.model_copy()
    copy.__class__ = _protected_model_class(base, w)
    return copy


# ---------------------------------------------------------------------------
# Embeddings and vector stores (destination rag)
# ---------------------------------------------------------------------------


def _embed_model_name(emb: Any) -> str:
    for attr in ("model", "model_name", "deployment"):
        v = getattr(emb, attr, None)
        if isinstance(v, str) and v:
            return v
    return type(emb).__name__


def _embeddings_class(base: type) -> type:
    from taintward.sdk.integrations._embed import protected_class
    return protected_class(base, "langchain", _embed_model_name, (
        "embed_documents", "embed_query", "aembed_documents", "aembed_query"))


def protect_embeddings(embeddings: Any, *, ward: Ward | None = None) -> Any:
    """Return a protected copy of a LangChain ``Embeddings`` model: the text
    it sends to the embedding provider is masked for the ``rag``
    destination, and an ``embeddings <model>`` span is recorded."""
    from taintward.sdk.integrations._common import is_protected, protected_copy
    if is_protected(embeddings):
        return embeddings
    return protected_copy(embeddings, _embeddings_class, ward or _resolve(None, None))


def _store_name(store: Any) -> str:
    return type(store).__name__


def _vectorstore_class(base: type) -> type:
    from langchain_core.vectorstores import VectorStore

    from taintward.sdk.integrations._common import ward_of
    from taintward.sdk.integrations._embed import store_async, store_sync

    def texts_content(texts, metadatas) -> dict:
        content: dict = {"texts": list(texts)}
        if metadatas is not None:
            content["metadatas"] = list(metadatas)
        return content

    def docs_content(documents) -> dict:
        return {"documents": [{"page_content": d.page_content, "metadata": dict(d.metadata)}
                              for d in documents]}

    def masked_docs(documents, content) -> list:
        return [d.model_copy(update={"page_content": m["page_content"],
                                     "metadata": m["metadata"]})
                for d, m in zip(documents, content["documents"])]

    ns: dict[str, Any] = {}

    def add_texts(self, texts, metadatas=None, **kwargs):
        return store_sync(ward_of(self), "langchain", _store_name(self),
                          texts_content(texts, metadatas),
                          lambda c: super(cls, self).add_texts(
                              c["texts"], c.get("metadatas"), **kwargs))

    async def aadd_texts(self, texts, metadatas=None, **kwargs):
        return await store_async(ward_of(self), "langchain", _store_name(self),
                                 texts_content(texts, metadatas),
                                 lambda c: super(cls, self).aadd_texts(
                                     c["texts"], c.get("metadatas"), **kwargs))

    def add_documents(self, documents, **kwargs):
        documents = list(documents)
        return store_sync(ward_of(self), "langchain", _store_name(self),
                          docs_content(documents),
                          lambda c: super(cls, self).add_documents(
                              masked_docs(documents, c), **kwargs))

    async def aadd_documents(self, documents, **kwargs):
        documents = list(documents)
        return await store_async(ward_of(self), "langchain", _store_name(self),
                                 docs_content(documents),
                                 lambda c: super(cls, self).aadd_documents(
                                     masked_docs(documents, c), **kwargs))

    # Only the methods the store implements itself: VectorStore's defaults
    # call the store's own ones (add_texts -> add_documents or back), and
    # overriding both defaults of a store that has neither would loop.
    for name, fn in (("add_texts", add_texts), ("aadd_texts", aadd_texts),
                     ("add_documents", add_documents), ("aadd_documents", aadd_documents)):
        if getattr(base, name, None) is not getattr(VectorStore, name, None):
            ns[name] = fn
    cls = type("Protected", (base,), ns)
    return cls


def protect_vectorstore(store: Any, *, ward: Ward | None = None) -> Any:
    """Return a protected copy of a LangChain ``VectorStore``: the text and
    metadata of everything added are masked for the ``rag`` destination
    before they are embedded and stored (a ``vectorstore.add`` span). Ids
    are kept as given."""
    from taintward.sdk.integrations._common import is_protected, protected_copy
    if is_protected(store):
        return store
    return protected_copy(store, _vectorstore_class, ward or _resolve(None, None))


__all__ = ["wrap_tool", "wrap_tools", "protect_chat_model", "redact_message",
           "restore_message", "protect_embeddings", "protect_vectorstore"]
