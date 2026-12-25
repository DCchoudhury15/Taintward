"""Google Agent Development Kit (ADK) adapter.

``wrap_tools(tools, mapping)`` takes what ``LlmAgent(tools=...)`` takes:
plain functions (made into ``FunctionTool``), ``BaseTool`` objects and
toolsets (``McpToolset`` and others). Tools come back as protected copies
whose ``run_async`` goes through the destination gate for the tool's name; a
toolset comes back as a copy whose ``get_tools`` returns protected tools.
The ``ToolContext`` is passed through untouched.

``protect_model(model)`` takes a ``BaseLlm`` (``Gemini``, ``LiteLlm``, ...)
or a model name (resolved with ADK's model registry) and returns a
protected copy. Each ``generate_content_async`` request is redacted for the
``llm`` destination: the system instruction and the data in all parts (text,
function calls and responses, code the model ran and its output, text files).
Only ids, names, file addresses and what the provider signed (``_READER``)
are left as they are. The labels are redacted, too, and what a model object
such as ``LiteLlm(..., user=...)`` adds to each request. With placeholders on,
every response is restored. A streamed response hands out restored copies of
its partial chunks; their text goes through a ``StreamRestorer``, so a
placeholder split across two partial chunks is restored whole (text held back
for that comes in one extra partial chunk before the final response). A
conversation with Claude is sent the same way again when it goes on, and one
that Google keeps (``use_interactions_api``) goes on with the same
placeholders (see ``_history.py``).

    agent = LlmAgent(name="support", model=tw.protect_adk_model("gemini-2.5-flash"),
                     tools=tw.wrap_adk_tools([lookup, send_email]))
"""

from __future__ import annotations

import inspect
import itertools
from typing import Any, Iterable, Mapping

from google.adk.models.base_llm import BaseLlm
from google.adk.models.registry import LLMRegistry
from google.adk.tools import FunctionTool
from google.adk.tools.base_tool import BaseTool
from google.adk.tools.base_toolset import BaseToolset
from google.genai import types

from taintward.sdk import placeholders as ph
from taintward.sdk.destinations import DEST_LLM
from taintward.sdk.integrations import Ward, _resolve
from taintward.sdk.integrations import _history as hist
from taintward.sdk.integrations._common import (
    finish_llm,
    is_protected,
    isolated_aiter,
    llm_call,
    protected_copy,
    tool_call,
    ward_of,
)
from taintward.sdk.integrations._parts import Fn, Reader
from taintward.sdk.integrations._payload import plain_view
from taintward.sdk.integrations._settings import Settings
from taintward.sdk.integrations._stream import Pieces
from taintward.sdk.redact import redact_payload

FRAMEWORK = "google-adk"


# ---------------------------------------------------------------------------
# tools
# ---------------------------------------------------------------------------

def _tool_class(base: type) -> type:
    class Protected(base):  # type: ignore[misc, valid-type]
        async def run_async(self, *, args, tool_context):
            with tool_call(ward_of(self), self.name, FRAMEWORK, kwargs=args) as call:
                out = await super().run_async(args=call.kwargs, tool_context=tool_context)
                call.record_result(out, view=plain_view(out))
            return out

    return Protected


def _toolset_class(base: type) -> type:
    class Protected(base):  # type: ignore[misc, valid-type]
        async def get_tools(self, readonly_context=None):
            tools = super().get_tools(readonly_context)
            if inspect.isawaitable(tools):
                tools = await tools
            return [_wrap_one(t, ward_of(self)) for t in tools]

    return Protected


def _wrap_one(tool: Any, ward: Ward) -> Any:
    if is_protected(tool):
        return tool
    if isinstance(tool, BaseToolset):
        return protected_copy(tool, _toolset_class, ward)
    if not isinstance(tool, BaseTool):
        if not callable(tool):
            return tool
        tool = FunctionTool(tool)
    return protected_copy(tool, _tool_class, ward)


def wrap_tools(tools: Iterable[Any], mapping: Mapping[str, Any] | None = None, *,
               ward: Ward | None = None) -> list[Any]:
    w = _resolve(ward, mapping)
    return [_wrap_one(t, w) for t in tools]


# ---------------------------------------------------------------------------
# model
# ---------------------------------------------------------------------------

# What is not user data in a part: ids and names, files and their addresses,
# and what the provider signed.
_READER = Reader(own=("google.genai.",), mime="mime_type", keep=frozenset({
    "id", "name", "mime_type", "file_uri", "data", "thought_signature", "thought",
    "will_continue", "scheduling", "media_resolution", "video_metadata", "media_processing",
    "language_code", "start_offset", "end_offset", "finished", "json_path",
}))


def _map(obj: Any, fn: Fn) -> Any:
    """A copy of a ``Content``, a part, a string or a list of them with ``fn``
    on the data in it."""
    if isinstance(obj, str):
        return fn("text", obj)
    if isinstance(obj, types.Content):
        return obj.model_copy(update={"parts": [_READER.map(p, fn) for p in obj.parts or []]})
    if isinstance(obj, (list, tuple)):
        return [_map(x, fn) for x in obj]
    return _READER.map(obj, fn) if _READER.is_own(obj) else obj


def _values(obj: Any) -> list:
    out: list = []

    def take(name: str, value: Any) -> Any:
        out.append(value)
        return value

    _map(obj, take)
    return out


def _redactor(placeholders: Any) -> Fn:
    # A value is data only (text, function call arguments, function responses),
    # with no protocol fields around it, so every key in it is redacted: a
    # response {"name": ..., "id": ...} too.
    return lambda _name, value: redact_payload(value, DEST_LLM, placeholders=placeholders)


def _part_data(p: types.Part) -> dict:
    """A part of an answer as plain data (see ``_history``)."""
    signature = p.thought_signature.decode("latin-1") if p.thought_signature else None
    if p.thought:
        return ({"type": "thinking", "thinking": p.text, "signature": signature} if p.text
                else {"type": "redacted_thinking", "data": signature})
    if p.text is not None:
        return {"type": "text", "text": p.text}
    if p.function_call is not None:
        return {"type": "call", "args": p.function_call.args}
    return {"type": "part", "content": _READER.values(p)}


def _put(p: types.Part, fields: Mapping[str, Any]) -> types.Part:
    """The part with these fields of ``_part_data``."""
    for name in ("thinking", "text"):
        if name in fields:
            return p.model_copy(update={"text": fields[name]})
    if "args" in fields:
        return p.model_copy(update={"function_call": p.function_call.model_copy(
            update={"args": fields["args"]})})
    values = iter(fields.get("content", ()))
    return _READER.map(p, lambda _name, value: next(values, value))


def _answer(content: Any) -> list[dict]:
    return [_part_data(p) for p in getattr(content, "parts", None) or []]


def _turn(c: types.Content) -> hist.Turn:
    parts, answer = c.parts or [], c.role in hist.ANSWER_ROLES

    def redact(placeholders: Any, own: hist.Own) -> types.Content:
        fn = _redactor(placeholders)
        return c.model_copy(update={"parts": [
            _put(p, own[i]) if i in own else _READER.map(p, fn) for i, p in enumerate(parts)]})

    return hist.Turn([] if answer else [{name: v} for p in parts for name, v in _READER.items(p)],
                     redact, _answer(c) if answer else [], answer=answer, view=_values,
                     results=not answer and any(p.function_response for p in parts))


def _with_line(system: Any, line: str) -> Any:
    """The system instruction with the line for the model at its end."""
    if not system or isinstance(system, str):
        return f"{system}\n\n{line}" if system else line
    if isinstance(system, types.Content):
        return system.model_copy(update={"parts": [*(system.parts or []), types.Part(text=line)]})
    return [*(system if isinstance(system, (list, tuple)) else [system]), line]


def _sealed(contents: Iterable[types.Content | None]) -> list[dict]:
    """The model's reasoning, encrypted for a later request."""
    return [{"type": "reasoning", "encrypted_content": p.thought_signature.decode("latin-1")}
            for c in contents if c is not None for p in c.parts or [] if p.thought_signature]


# ADK adds this label to every request: the name of the agent in the code.
_OWN_LABEL = "adk_agent_name"


class _Request:
    """The gate for one request: what the model object and the config have next
    to the conversation, the system instruction, and the contents."""

    def __init__(self, llm: Any, request: Any, ward: Ward) -> None:
        self.llm, self.request, self.ward = llm, request, ward
        config = request.config
        self._labels = dict(getattr(config, "labels", None) or {})
        self._http = getattr(config, "http_options", None)
        self._settings = Settings(llm, {
            "labels": {k: v for k, v in self._labels.items() if k != _OWN_LABEL},
            "extra_body": getattr(self._http, "extra_body", None)})
        model = str(request.model or llm.model)
        contents = list(request.contents or [])
        self.history = hist.history_for(
            ward, model, to="gemini", parts=_sealed(contents), settings={
                **self._settings.fields(),
                "previous_response_id": getattr(request, "previous_interaction_id", None)})
        self.pmap = self.history.pmap
        system = getattr(config, "system_instruction", None)
        texts = self._settings.texts
        self._request = hist.Request({**texts, "system": hist.Turn(
            _values(system), lambda placeholders, _own: _map(system, _redactor(placeholders)), view=_values),
            "contents": [_turn(c) for c in contents]}, self.history)
        self.call = llm_call(ward, model, FRAMEWORK, "gemini", {
            **texts, "system": _values(system), "contents": [_values(c) for c in contents]},
            self.pmap, redact=self._request.redact, view=self._view)

    def _view(self, sent: dict) -> dict:
        shown = self._request.view(sent)
        system, contents = shown.pop("system"), shown.pop("contents")
        if self._request.talk:
            system, contents = _values(system), [_values(c) for c in contents]
        return {**shown, "system": system, "parts": [v for values in contents for v in values]}

    def send(self) -> Any:
        """The request to send. ``llm`` is then the model object to use."""
        talk = self._request.talk
        if talk is None:  # DRY_RUN
            return self.request
        self._settings.apply(self.call.kwargs)
        self.llm, given = self._settings.llm, self._settings.kwargs
        system, contents = talk["system"], list(talk["contents"])
        found = self.history.line(self.ward)
        if found is not None:
            self.call.span.set_attribute("taintward.placeholders.instruction", True)
            line, place = found
            if place is None:
                system = _with_line(system, line)
            else:
                c = contents[place]
                contents[place] = c.model_copy(update={
                    "parts": [*(c.parts or []), types.Part(text=ph.note_for(line))]})
        update: dict[str, Any] = {"contents": contents}
        if self.request.config is not None:
            new: dict[str, Any] = {"system_instruction": system}
            if self._labels:
                new["labels"] = {**self._labels, **given["labels"]}
            if self._http is not None and given["extra_body"]:
                new["http_options"] = self._http.model_copy(update={"extra_body": given["extra_body"]})
            update["config"] = self.request.config.model_copy(update=new)
        return self.request.model_copy(update=update)

    def done(self, resp: Any, as_json: bool, *, streamed: bool) -> None:
        if streamed and resp.content is not None and not self.history.steady:
            resp.content = _joined(resp.content)
        wrote = _answer(resp.content)
        sealed = _sealed([resp.content])
        if (finish_llm(self.call, self.ward, self.pmap, _view(resp), json_content=as_json)
                and resp.content is not None):
            resp.content = _restore(resp.content, self.pmap, as_json)
        self.history.remember(wrote, _answer(resp.content))
        self.history.answered(getattr(resp, "interaction_id", None), sealed)


def _joined(content: types.Content) -> types.Content:
    """With the Interactions API, ADK makes a part of each piece of a streamed
    text, and a value can be spread over some of them. Here it is one part, as
    in an answer that is not streamed."""
    def kind(p: types.Part) -> bool | None:
        """None: more than a text."""
        plain = p.text is not None and all(v is None for name, v in p if name not in ("text", "thought"))
        return bool(p.thought) if plain else None

    parts: list = []
    for thought, group in itertools.groupby(content.parts or [], kind):
        texts = list(group)
        parts += texts if thought is None or len(texts) < 2 else [
            texts[0].model_copy(update={"text": "".join(p.text or "" for p in texts)})]
    return content.model_copy(update={"parts": parts})


def _as_json(config: Any) -> bool:
    """Does the request ask for a JSON answer?"""
    return (getattr(config, "response_mime_type", None) == "application/json"
            or getattr(config, "response_schema", None) is not None
            or getattr(config, "response_json_schema", None) is not None)


def _restore(content: types.Content, pmap: Any, as_json: bool) -> types.Content:
    def read(name: str, value: Any) -> Any:
        return pmap.restore_json(value) if as_json and name == "text" else pmap.restore(value)

    return content.model_copy(update={"parts": [
        p.model_copy(update={"text": pmap.restore_exact(p.text)}) if p.thought and p.text
        else _READER.map(p, read) for p in content.parts or []]})


def _view(resp: Any) -> Any:
    content = getattr(resp, "content", None)
    return None if content is None else _values(content)


class _Partials:
    """Restored copies of partial (streamed) responses. Text, thought text
    and the pieces of function call arguments are restored piece by piece; the
    model's own chunks keep the placeholders."""

    def __init__(self, pmap, as_json: bool) -> None:
        self.p = Pieces(pmap)
        self.pmap = self.p.pmap
        self.mode = {"thought": "exact", "text": "json" if as_json else "text"}
        self.last = None
        self.seen = False

    def partial(self, resp):
        self.seen = True
        if self.pmap is None or resp.content is None:
            return resp
        new = resp.model_copy(deep=True)
        for part in new.content.parts or []:
            if part.text:
                kind = "thought" if part.thought else "text"
                part.text = self.p.push(kind, part.text, self.mode[kind])
            elif part.function_call is not None:
                self._call(part.function_call)
        self.last = new
        return new

    def _call(self, call: Any) -> None:
        if call.args and self.pmap is not None:
            call.args = self.pmap.restore(call.args)
        for arg in getattr(call, "partial_args", None) or []:
            if isinstance(arg.string_value, str):
                if not arg.json_path:  # Interactions API: a piece of all arguments as JSON
                    arg.string_value = self.p.push((call.name, None), arg.string_value, "json")
                    continue
                key = (call.id or call.name, arg.json_path)
                arg.string_value = self.p.push(key, arg.string_value)
                if not arg.will_continue:
                    arg.string_value += self.p.flush(key)

    def held(self) -> list:
        """Extra partial chunks with the held text, before the stream ends."""
        out: list = []
        for key in self.p.holding(lambda key: key in self.mode):
            rest = self.p.flush(key)
            if rest and self.last is not None:
                part = types.Part(text=rest, thought=True if key == "thought" else None)
                content = types.Content(role=self.last.content.role or "model", parts=[part])
                out.append(self.last.model_copy(update={"content": content}))
        return out


def _model_class(base: type) -> type:
    class Protected(base):  # type: ignore[misc, valid-type]
        def generate_content_async(self, llm_request, stream: bool = False):
            return isolated_aiter(self._taintward_generate(llm_request, stream))

        async def _taintward_generate(self, llm_request, stream):
            request = _Request(self, llm_request, ward_of(self))
            as_json = _as_json(llm_request.config)
            with request.call:
                sent = request.send()
                partials = _Partials(request.pmap, as_json)
                async for resp in super(Protected, request.llm).generate_content_async(sent, stream):
                    if not getattr(resp, "partial", False):
                        for extra in partials.held():
                            yield extra
                        request.done(resp, as_json, streamed=partials.seen)
                    else:
                        resp = partials.partial(resp)
                    yield resp
                for extra in partials.held():
                    yield extra
            for name, value in vars(request.llm).items():  # the client that it made for its first request
                vars(self).setdefault(name, value)

    return Protected


def protect_model(model: Any, *, ward: Ward | None = None) -> BaseLlm:
    if isinstance(model, str):
        model = LLMRegistry.new_llm(model)
    if is_protected(model):
        return model
    return protected_copy(model, _model_class, _resolve(ward, None))


__all__ = ["wrap_tools", "protect_model"]
