"""Pydantic AI adapter.

``TaintwardModel(model)`` wraps any Pydantic AI model (an object or a name
such as ``"openai:gpt-4.1"``). Every request is redacted for the ``llm``
destination: instructions, system and user prompts, text files, tool results,
retry prompts and earlier model responses (text, thinking, tool call
arguments). Every other kind of part is read field by field, too: only ids,
names, file addresses and the provider's own data (``_READER``) are left as
they are. With placeholders on, the response from ``request`` is restored
(text, thinking and tool call arguments). ``request_stream`` (``run_stream``,
``iter``) redacts the request too, and the stream hands out restored events:
text, thinking and tool call argument deltas (a placeholder split across
deltas is restored whole), and ``get()`` returns the restored response, so
the output and the message history hold real values.

Redacted the same way: a request that only counts tokens, one for a summary
of the conversation (``compact_messages``), text in the settings of the model
or of a run (``openai_user``, ``extra_body``, ..., see ``_settings.py``), and a
conversation that the provider keeps and that goes on by its id. The requests
of a batch get masks: their answers come back later, in another call, and
could not be restored.

``TaintwardToolset(toolset)`` wraps any toolset (``FunctionToolset``, an MCP
server, ...); ``wrap_tools([fn, Tool(...)])`` builds a ``FunctionToolset``
and wraps it. Every tool call goes through the destination gate for the
tool's name, after Pydantic AI has validated the arguments.

    agent = Agent(tw.protect_pydantic_ai_model("openai:gpt-4.1"),
                  toolsets=[tw.wrap_pydantic_ai_tools([lookup, send_email])])

Tools registered with ``@agent.tool`` live in the agent's own toolset and
are not covered; pass them through ``wrap_tools`` instead.
"""

from __future__ import annotations

import dataclasses
import logging
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Iterable, Iterator, Mapping

from pydantic_ai import messages as _messages
from pydantic_ai.messages import (
    InstructionPart,
    ModelMessage,
    ModelRequest,
    ModelResponse,
    PartDeltaEvent,
    PartEndEvent,
    PartStartEvent,
    TextContent,
    TextPart,
    TextPartDelta,
    ThinkingPart,
    ThinkingPartDelta,
    ToolCallPart,
    ToolCallPartDelta,
    UserPromptPart,
)
from pydantic_ai.models.wrapper import WrapperModel
from pydantic_ai.settings import merge_model_settings
from pydantic_ai.toolsets import AbstractToolset, FunctionToolset
from pydantic_ai.toolsets.wrapper import WrapperToolset

from taintward.sdk import placeholders as ph
from taintward.sdk.destinations import DEST_LLM
from taintward.sdk.integrations import Ward, _resolve
from taintward.sdk.integrations import _history as hist
from taintward.sdk.integrations._common import COUNT, finish_llm, llm_call, tool_call
from taintward.sdk.integrations._parts import Fn, Reader
from taintward.sdk.integrations._payload import keep_sealed, plain_view
from taintward.sdk.integrations._settings import Settings
from taintward.sdk.integrations._stream import Pieces, StreamCall
from taintward.sdk.integrations.llm_clients import _warn_batch_once
from taintward.sdk.redact import redact_payload

log = logging.getLogger("taintward.sdk")

FRAMEWORK = "pydantic-ai"

# What is not user data in a message: ids and names, addresses of files, what
# the provider made and wants back as it is, and what the application keeps
# for itself (``metadata`` is sent to no model).
_READER = Reader(own=("pydantic_ai.",), mime="media_type", keep=frozenset({
    "id", "tool_call_id", "tool_name", "tool_kind", "tools_added", "name", "part_kind", "kind",
    "provider_name", "provider_details", "signature", "vendor_metadata", "file_id", "data",
    "url", "force_download", "media_type", "_media_type", "_identifier", "metadata",
    "dynamic_ref", "scope", "speaker", "outcome", "retry", "base_hash", "settings", "top_level",
    "timestamp", "interrupted_at_ms", "ttl", "dynamic", "on_change", "anchor", "value",
}))
_STRUCTURED = getattr(_messages, "StructuredContent", ())
_NATIVE_RETURN = getattr(_messages, "NativeToolReturnPart",
                         getattr(_messages, "BuiltinToolReturnPart", ()))
_SUMMARY = getattr(_messages, "CompactionPart", ())


def _map_part(part: Any, fn) -> Any:
    """A copy of one part with ``fn(field, value)`` on the user data in it."""
    if isinstance(part, _NATIVE_RETURN):  # the provider encrypts some of its results
        return _READER.map(part, lambda name, v: keep_sealed(v, fn(name, v)))
    new = _READER.map(part, fn)
    items = getattr(new, "content", None)
    if new is not part and isinstance(items, (list, tuple)):
        # The text of a structured value is made from ``value``, which some
        # models are sent instead. Pydantic AI asks a redaction step to send
        # the text alone.
        plain = [TextContent(content=x.content) if isinstance(x, _STRUCTURED) and x is not old else x
                 for x, old in zip(items, part.content)]
        if any(x is not y for x, y in zip(plain, items)):
            new = dataclasses.replace(new, content=plain)
    return new


# --- one request -----------------------------------------------------------

def _part_data(part: Any) -> dict:
    """A part of an answer as plain data (see ``_history``)."""
    if isinstance(part, ThinkingPart):
        return {"type": "thinking", "thinking": part.content, "signature": part.signature}
    if isinstance(part, _SUMMARY):
        details = part.provider_details or {}
        return {"type": "compaction", "content": part.content, "signature": details.get("signature"),
                "encrypted_content": details.get("encrypted_content")}
    if isinstance(part, TextPart):
        return {"type": "text", "text": part.content}
    if _streamed_field(part) == "args":
        return {"type": "call", ("arguments" if isinstance(part.args, str) else "args"): part.args}
    return {"type": part.part_kind, "content": _READER.values(part)}


def _put(part: Any, fields: Mapping[str, Any]) -> Any:
    """The part with these fields of ``_part_data``."""
    if isinstance(part, _SUMMARY):
        return dataclasses.replace(part, content=fields.get("content"))
    for name, field in (("thinking", "content"), ("text", "content"),
                        ("arguments", "args"), ("args", "args")):
        if name in fields:
            return dataclasses.replace(part, **{field: fields[name]})
    values = iter(fields.get("content", ()))
    return _map_part(part, lambda _name, value: next(values, value))


def _redactor(placeholders) -> Fn:
    # A value is data only (text, tool arguments, tool results), with no
    # protocol fields around it, so every key in it is redacted.
    return lambda _name, value: redact_payload(value, DEST_LLM, placeholders=placeholders)


def _turn(m: ModelMessage) -> hist.Turn:
    answer = isinstance(m, ModelResponse)

    def redact(placeholders: Any, own: hist.Own) -> ModelMessage:
        fn = _redactor(placeholders)
        changes: dict[str, Any] = {"parts": [
            _put(p, own[i]) if i in own else _map_part(p, fn) for i, p in enumerate(m.parts)]}
        if isinstance(m, ModelRequest) and isinstance(m.instructions, str):
            changes["instructions"] = fn("instructions", m.instructions)
        return dataclasses.replace(m, **changes)

    return hist.Turn([] if answer else [{name: v} for p in m.parts for name, v in _READER.items(p)],
                     redact, [_part_data(p) for p in m.parts] if answer else [],
                     answer=answer, closed=answer and _call_open(m), view=_values,
                     results=any(p.part_kind in ("tool-return", "retry-prompt") for p in m.parts))


def _turns(m: ModelMessage) -> tuple[hist.Turn, ...]:
    """What is before a summary in an answer, the summary, what is behind it."""
    at = [i for i, p in enumerate(m.parts) if isinstance(p, _SUMMARY) and hist.is_summary(_part_data(p))]
    if not at or not isinstance(m, ModelResponse):
        return (_turn(m),)
    pieces = m.parts[:at[-1]], m.parts[at[-1]:at[-1] + 1], m.parts[at[-1] + 1:]
    return tuple(_turn(dataclasses.replace(m, parts=list(parts))) for parts in pieces if parts)


def _join(pieces: list[ModelResponse]) -> ModelResponse:
    return dataclasses.replace(pieces[0], parts=[p for piece in pieces for p in piece.parts])


def _call_open(m: ModelMessage) -> bool:
    """Is there a call that the provider still works on?"""
    done = {p.tool_call_id for p in m.parts if isinstance(p, _NATIVE_RETURN)}
    return any(isinstance(p, _NATIVE_CALL) and p.tool_call_id not in done for p in m.parts)


def _values(m: Any) -> list:
    """The user data in a message, or in a list of instruction parts."""
    return [v for p in (m if isinstance(m, list) else m.parts) for v in _READER.values(p)]


def _instructions(messages: list[ModelMessage], params: Any) -> list:
    """The parts of the instructions. When the request parameters have none,
    a model reads the ones of the last request."""
    parts = getattr(params, "instruction_parts", None)
    if parts is None:
        text = next((m.instructions for m in reversed(messages) if isinstance(m, ModelRequest)), None)
        parts = [InstructionPart(content=text)] if isinstance(text, str) else []
    return parts


def _keeps_answers(model: Any, id_: Any = None) -> bool:
    """Can a later request name this answer in place of the messages?"""
    while isinstance(model, WrapperModel):
        model = model.wrapped
    return str(id_).startswith("resp_") or any(
        c.__name__ in ("OpenAIResponsesModel", "XaiModel") for c in type(model).__mro__)


def _sealed(messages: list[ModelMessage]) -> Iterator[dict]:
    """What only the provider can read in a later request: reasoning (encrypted
    or by its id), summaries."""
    for part in (p for m in messages for p in m.parts if isinstance(p, (ThinkingPart, _SUMMARY))):
        data = _part_data(part)
        yield {"type": data["type"], "id": part.id, "encrypted_content": data.get("encrypted_content") or (
            data["signature"] if isinstance(part, ThinkingPart) else None)}


class _Request:
    """The gate for one request: its settings with text in them, the
    instructions, and the messages. ``focus``: what a summary should keep.
    ``masks``: its answer comes to another call, so nothing can be restored."""

    def __init__(self, model: TaintwardModel, messages: list[ModelMessage], settings: Any, params: Any, *,
                 counts: bool = False, cut: bool = False, focus: str | None = None, masks: bool = False) -> None:
        self.ward = _resolve(model.ward, None)
        self.messages, self.params, self.settings, self.focus = messages, params, settings, focus
        self._model = model
        given = merge_model_settings(model.settings, settings) or {}
        self._given = Settings(None, {**given, **({"compaction": {"instructions": focus}} if focus else {})})
        self.history = hist.History(None) if masks else self._history(given, counts, cut)
        self.pmap = self.history.pmap
        parts = _instructions(messages, params)
        texts = self._given.texts
        request = hist.Request({**texts, "instructions": hist.Turn(
            _values(parts), lambda placeholders, _own: [_map_part(p, _redactor(placeholders)) for p in parts],
            view=_values), "messages": [_turns(m) for m in messages]}, self.history, _join)

        def view(sent: dict) -> dict:
            shown = request.view(sent)
            each = [shown.pop("instructions"), *shown.pop("messages")]
            return {**shown, "parts": [v for m in each for v in (_values(m) if request.talk else m)]}
        self.call = llm_call(
            self.ward, model.model_name, FRAMEWORK, model.system,
            {**texts, "instructions": _values(parts), "messages": [_values(m) for m in messages]},
            self.pmap, redact=request.redact, view=view,
            operation="batch" if masks else COUNT if counts else "chat")
        self._request = request

    def _history(self, given: Mapping, counts: bool, cut: bool) -> hist.History:
        model, messages = self._model, self.messages
        steady = model.system == "anthropic" or hist.is_claude(model.model_name) or any(
            isinstance(p, ThinkingPart) and p.signature and p.provider_name in ("anthropic", "bedrock")
            for m in messages for p in m.parts)
        fields = {k: v for k, v in self._given.fields().items() if v != "auto"}
        talk, seen = given.get("openai_conversation_id"), None
        if talk or given.get("openai_previous_response_id"):  # it leaves out the messages up to that answer
            last = next((m for m in reversed(messages) if getattr(m, "provider_response_id", None)), None)
            seen = last.provider_response_id if last is not None else None
            if talk == "auto":
                talk = (last.provider_details or {}).get("conversation_id") if last is not None else None
            fields["conversation"] = talk
        return hist.history_for(self.ward, model.model_name, to=model.system, settings=fields, parts=_sealed(messages),
                                seen=seen, steady=bool(steady), counts=counts, cut=cut)

    def ready(self, line: bool = True) -> _Request:
        """When the gate is open: ``messages``, ``params``, ``settings`` and
        ``focus`` are then what to send. ``line``: with the one for the model."""
        talk = self._request.talk
        if talk is None:  # DRY_RUN
            return self
        parts, self.messages = talk["instructions"], talk["messages"]
        before = self._given.kwargs
        given = dict(before)
        self._given.apply(self.call.kwargs)
        changed = {k: v for k, v in before.items() if v is not given[k]}
        if self.focus:
            self.focus = before["compaction"]["instructions"]
            changed.pop("compaction", None)
        if changed:
            self.settings = {**(self.settings or {}), **changed}
        has_parts = getattr(self.params, "instruction_parts", None) is not None
        found = self.history.line(self.ward) if line else None
        if found is not None:
            self.call.span.set_attribute("taintward.placeholders.instruction", True)
            text, place = found
            if self.focus and _keeps_answers(self._model):  # OpenAI gets it in place of the instructions
                self.focus = f"{self.focus}\n\n{text}"
            elif place is None:
                self.messages, parts = _add_instruction(self.messages, parts, text)
            else:
                m = self.messages[place]
                self.messages[place] = dataclasses.replace(
                    m, parts=[*m.parts, UserPromptPart(content=ph.note_for(text))])
        if has_parts:
            self.params = dataclasses.replace(self.params, instruction_parts=parts)
        return self

    def remember(self, wrote: ModelResponse, gave: ModelResponse) -> None:
        self.history.remember([_part_data(p) for p in wrote.parts], [_part_data(p) for p in gave.parts])
        if _keeps_answers(self._model, wrote.provider_response_id):
            self.history.answered(wrote.provider_response_id, _sealed([wrote]))

    def done(self, resp: ModelResponse) -> ModelResponse:
        wrote = dataclasses.replace(resp)
        if finish_llm(self.call, self.ward, self.pmap, _resp_view(resp)):
            resp = _restore(resp, self.pmap)
        self.remember(wrote, resp)
        return resp


def _add_instruction(messages: list[ModelMessage], parts: list, line: str) -> tuple[list[ModelMessage], list]:
    """The line for the model goes to the end of the instructions. A model
    reads them from the parts in the request parameters, or, when there are
    none, from the last request, which holds the same text."""
    parts = [*parts, InstructionPart(content=line, dynamic=True)]
    for i in range(len(messages) - 1, -1, -1):
        m = messages[i]
        if isinstance(m, ModelRequest):
            ins = f"{m.instructions}\n\n{line}" if m.instructions else line
            m = dataclasses.replace(m, instructions=ins)
            return [*messages[:i], m, *messages[i + 1:]], parts
    return messages, parts


def _restore_value(pmap):
    def restore(name: str, value: Any) -> Any:
        if name == "args" and isinstance(value, str):
            return pmap.restore_json(value)
        return pmap.restore(value) if isinstance(value, (str, dict, list)) else value
    return restore


def _is_signed(part: Any) -> bool:
    """It has to go back to the provider the way it was written."""
    return isinstance(part, (ThinkingPart, _SUMMARY)) and isinstance(part.content, str)


def _restore(resp: ModelResponse, pmap) -> ModelResponse:
    resp.parts = [
        dataclasses.replace(p, content=pmap.restore_exact(p.content)) if _is_signed(p)
        else _map_part(p, _restore_value(pmap)) for p in resp.parts]
    return resp


def _resp_view(resp: ModelResponse) -> list:
    return [v for p in resp.parts for v in _READER.values(p)]


# --- streams ---------------------------------------------------------------

# Delta type -> (the field with streamed text, restore mode)
_DELTAS = {TextPartDelta: ("content_delta", "text"),
           ThinkingPartDelta: ("content_delta", "exact"),
           ToolCallPartDelta: ("args_delta", "json")}
_PART_DELTA = {TextPart: TextPartDelta, ThinkingPart: ThinkingPartDelta,
               ToolCallPart: ToolCallPartDelta}
_NATIVE_CALL = getattr(_messages, "NativeToolCallPart",
                       getattr(_messages, "BuiltinToolCallPart", ()))


def _streamed_field(part: Any) -> str | None:
    """The field of a part that comes in deltas (None: it comes whole)."""
    if isinstance(part, (TextPart, ThinkingPart)):
        return "content"
    return "args" if isinstance(part, (ToolCallPart, _NATIVE_CALL)) else None


def _delta_type(part: Any) -> type:
    return next((d for t, d in _PART_DELTA.items() if isinstance(part, t)), ToolCallPartDelta)


def _restore_args(pmap, args: Any) -> Any:
    """Tool call arguments of a streamed part: a dict, complete JSON, or JSON
    that is not complete yet (``get()`` in the middle of a stream)."""
    return pmap.restore_json_fragment(args) if isinstance(args, str) else pmap.restore(args)


def _restore_part(part: Any, pmap) -> Any:
    """A restored copy of one part (the stream's own part is not changed)."""
    if pmap is None:
        return part
    field = "content" if _is_signed(part) else _streamed_field(part)
    if field is None:
        return _map_part(part, _restore_value(pmap))
    value = getattr(part, field)
    if field == "args":
        new = _restore_args(pmap, value)
    elif _is_signed(part):
        new = pmap.restore_exact(value)
    elif isinstance(value, str):
        new = pmap.restore_text(value, spaced=False)
    else:
        return part
    return part if new == value else dataclasses.replace(part, **{field: new})


class _Events:
    """Stream handler for Pydantic AI response events, keyed by part index.

    It also remembers the restored text it handed out per part, because
    ``get()`` in the middle of a stream must agree with it: Pydantic AI
    starts ``stream_text`` from ``get()`` and goes on with the events, so a
    snapshot that already restored the held tail would repeat it."""

    def __init__(self, pmap) -> None:
        self.p = Pieces(pmap)
        self.pmap = self.p.pmap
        self.kinds: dict[int, type] = {}
        self.sent: dict[int, str] = {}
        self.ended: set[int] = set()

    def _push(self, index: int, value: Any, mode: str) -> Any:
        if isinstance(value, dict):
            return self.pmap.restore(value) if self.pmap is not None else value
        out = self.p.push(index, value, mode)
        if isinstance(out, str):
            self.sent[index] = self.sent.get(index, "") + out
        return out

    def _held(self, index: int) -> list:
        self.ended.add(index)
        rest = self.p.flush(index)
        delta = self.kinds.get(index)
        if not rest or delta is None:
            return []
        self.sent[index] = self.sent.get(index, "") + rest
        field = _DELTAS[delta][0]
        return [PartDeltaEvent(index=index, delta=delta(**{field: rest}))]

    def part(self, index: int, part: Any) -> Any:
        """The restored copy of part ``index`` of a ``get()`` snapshot."""
        field = _streamed_field(part)
        value = getattr(part, field) if field else None
        if (field and index in self.sent and index not in self.ended and isinstance(value, str)
                and self.p.raw(index) == value):  # still streaming: what was sent
            return dataclasses.replace(part, **{field: self.sent[index]})
        return _restore_part(part, self.pmap)

    def item(self, ev: Any) -> list:
        if isinstance(ev, PartStartEvent):
            part = ev.part
            field = _streamed_field(part)
            if field is None:
                ev = dataclasses.replace(ev, part=_restore_part(part, self.pmap))
            else:
                self.kinds[ev.index] = _delta_type(part)
                value = getattr(part, field)
                new = self._push(ev.index, value, _DELTAS[self.kinds[ev.index]][1])
                if new != value:
                    ev = dataclasses.replace(
                        ev, part=dataclasses.replace(part, **{field: new}))
            return [ev]
        if isinstance(ev, PartDeltaEvent):
            spec = _DELTAS.get(type(ev.delta))
            if spec is not None:
                field, mode = spec
                value = getattr(ev.delta, field)
                new = self._push(ev.index, value, mode)
                if new != value:
                    ev = dataclasses.replace(
                        ev, delta=dataclasses.replace(ev.delta, **{field: new}))
            return [ev]
        if isinstance(ev, PartEndEvent):
            return [*self._held(ev.index),
                    dataclasses.replace(ev, part=_restore_part(ev.part, self.pmap))]
        return [ev]

    def end(self) -> list:
        out = []
        for index in self.p.holding():
            out += self._held(index)
        return out


async def _restored_events(events: AsyncIterator[Any], handler: _Events) -> AsyncIterator[Any]:
    async for ev in events:
        for out in handler.item(ev):
            yield out
    for out in handler.end():
        yield out


_STATE = "_taintward_stream"
_STREAM_CLASSES: dict[type, type] = {}


def _stream_class(base: type) -> type:
    cls = _STREAM_CLASSES.get(base)
    if cls is not None:
        return cls

    class Restoring(base):  # type: ignore[misc, valid-type]
        def __aiter__(self):
            state = self.__dict__[_STATE]
            if state["events"] is None:
                state["events"] = _restored_events(super().__aiter__(), state["handler"])
            return state["events"]

        def get(self):
            resp = super().get()
            handler = self.__dict__[_STATE]["handler"]
            return dataclasses.replace(
                resp, parts=[handler.part(i, p) for i, p in enumerate(resp.parts)])

    Restoring.__name__ = Restoring.__qualname__ = f"Taintward{base.__name__}"
    _STREAM_CLASSES[base] = Restoring
    return Restoring


def _restore_stream(stream: Any, pmap) -> None:
    """Make ``stream`` (a ``StreamedResponse``) hand out restored events and a
    restored ``get()``. Its own parts keep the placeholders."""
    try:
        stream.__dict__[_STATE] = {"handler": _Events(pmap), "events": None}
        stream.__class__ = _stream_class(type(stream))
    except (TypeError, AttributeError):  # pragma: no cover - a slotted stream class
        log.warning("taintward: cannot restore a %s stream; its text keeps placeholders",
                    type(stream).__name__)


@dataclasses.dataclass(init=False)
class TaintwardModel(WrapperModel):
    """A model whose requests go through the ``llm`` destination gate."""

    ward: Ward | None = None

    def __init__(self, wrapped: Any, *, ward: Ward | None = None):
        super().__init__(wrapped)
        self.ward = ward

    async def request(self, messages, model_settings, model_request_parameters):
        request = _Request(self, messages, model_settings, model_request_parameters)
        with request.call:
            send = request.ready()
            return request.done(await super().request(send.messages, send.settings, send.params))

    @asynccontextmanager
    async def request_stream(self, messages, model_settings, model_request_parameters,
                             run_context=None) -> AsyncIterator[Any]:
        request = _Request(self, messages, model_settings, model_request_parameters)
        # The span is entered and ended in a private context: Pydantic AI may
        # leave this context manager in another task than it entered it.
        sc = StreamCall(request.call, request.ward, request.pmap)
        sc.enter()
        view = None
        try:
            send = request.ready()
            async with super().request_stream(send.messages, send.settings, send.params,
                                              run_context) as stream:
                raw_get = type(stream).get  # the placeholder version, for the span
                if request.pmap is not None and request.pmap.can_restore():
                    _restore_stream(stream, request.pmap)
                try:
                    yield stream
                finally:
                    wrote = raw_get(stream)
                    view = _resp_view(wrote)
                    request.remember(wrote, stream.get())
        except BaseException as e:
            sc.end(view, exc=e, check=False)
            raise
        error = sc.end(view)
        if error is not None:
            raise error

    async def count_tokens(self, messages, model_settings, model_request_parameters):
        request = _Request(self, messages, model_settings, model_request_parameters, counts=True)
        with request.call:
            send = request.ready(line=False)
            return await super().count_tokens(send.messages, send.settings, send.params)

    async def compact_messages(self, request_context, *, instructions=None):
        given = request_context
        request = _Request(self, given.messages, given.model_settings, given.model_request_parameters,
                           cut=True, focus=instructions)
        with request.call:
            send = request.ready()
            return request.done(await super().compact_messages(dataclasses.replace(
                given, messages=send.messages, model_settings=send.settings,
                model_request_parameters=send.params), instructions=send.focus))

    async def batch_encode(self, request):
        given = request
        _warn_batch_once(_warned, "Pydantic AI batch requests")
        request = _Request(self, given.messages, given.model_settings, given.model_request_parameters, masks=True)
        with request.call:
            send = request.ready()
            return await super().batch_encode(dataclasses.replace(
                given, messages=send.messages, model_settings=send.settings, model_request_parameters=send.params))


_warned: list[bool] = []


def protect_model(model: Any, *, ward: Ward | None = None) -> TaintwardModel:
    if isinstance(model, TaintwardModel):
        return model
    return TaintwardModel(model, ward=ward)


@dataclasses.dataclass
class TaintwardToolset(WrapperToolset):
    """A toolset whose tool calls go through the destination gate."""

    ward: Ward | None = None

    async def call_tool(self, name, tool_args, ctx, tool):
        ward = _resolve(self.ward, None)
        with tool_call(ward, name, FRAMEWORK, kwargs=tool_args) as call:
            out = await super().call_tool(name, call.kwargs, ctx, tool)
            call.record_result(out, view=plain_view(out))
        return out


def wrap_toolset(toolset: AbstractToolset, mapping: Mapping[str, Any] | None = None, *,
                 ward: Ward | None = None) -> TaintwardToolset:
    if isinstance(toolset, TaintwardToolset):
        return toolset
    return TaintwardToolset(toolset, ward=_resolve(ward, mapping))


def wrap_tools(tools: Iterable[Any], mapping: Mapping[str, Any] | None = None, *,
               ward: Ward | None = None) -> TaintwardToolset:
    """Functions or ``Tool`` objects -> one protected ``FunctionToolset``."""
    return wrap_toolset(FunctionToolset(list(tools)), mapping, ward=ward)


__all__ = ["TaintwardModel", "TaintwardToolset", "protect_model", "wrap_toolset", "wrap_tools"]
