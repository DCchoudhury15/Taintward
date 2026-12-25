"""Redaction for raw LLM provider clients (OpenAI and Anthropic SDKs).

The LLM provider is an egress sink: everything in the request (system
prompt, user text, earlier tool results, earlier tool call arguments) leaves
the process. ``protect_openai(client)`` and ``protect_anthropic(client)``
patch the client *instance* so each request is redacted for the ``llm``
destination before it is sent, and a ``chat <model>`` span is recorded with
``taintward.destination=llm``.

Patched methods (sync and async clients):

* OpenAI: ``client.chat.completions.create`` / ``.parse``,
  ``client.responses.create`` / ``.parse`` / ``.compact`` and the older
  ``client.completions.create``
* what OpenAI keeps of a conversation: ``client.conversations.create`` /
  ``.update`` / ``.retrieve``, its ``items`` (``create``, ``retrieve``,
  ``list``), and ``client.responses.retrieve`` / ``.cancel`` and
  ``input_items.list``: what is sent is redacted, what comes back is restored
* OpenAI calls that only judge or count a text: ``client.moderations.create``,
  ``client.decisions.create``, ``client.responses.input_tokens.count``
* Anthropic: ``client.messages.create`` / ``.parse`` / ``.count_tokens``
  and the ``client.messages.stream()`` helper, and the same four on
  ``client.beta.messages``
* ``client.with_options(...)`` and ``client.copy(...)``: the client they
  return is protected too
* OpenAI embeddings: ``client.embeddings.create``. The input is masked for
  the ``rag`` destination (an embedding can be turned back into text), see
  ``_embed.py``.

The ``parse()`` helpers send their own request (they do not call
``create``), so they are patched the same way as ``create``: the request is
redacted and the parsed answer (``.parsed``, ``parsed_output``) is restored
with the rest of the response.

Use the protected OpenAI client with the OpenAI Agents SDK too
(``agents.set_default_openai_client(client)`` or
``OpenAIChatCompletionsModel(openai_client=client)``) so the agent's own model
calls are redacted.

With placeholders on (the default), the request carries stable placeholders
(``<PERSON_1>``, ``<SSN_1>``) instead of masks, and the response object is
restored in place before it is returned: message text, tool call arguments
(OpenAI JSON strings, Anthropic ``tool_use.input``) and Responses API output
items get the real values back. The span keeps the placeholder version.

With ``stream=True`` the same stream object is returned, and each chunk it
hands out is a restored copy: text deltas, tool call argument deltas
(JSON-escaped), and the full texts of the "done" events. A placeholder split
across two chunks is restored whole (the start is held back for a moment).
The span stays open until the stream ends and then records the answer. The
OpenAI ``chat.completions.stream()`` and ``responses.stream()`` helpers call
``create``, so they are covered too.

Anthropic's ``messages.stream()`` helper does not call ``create``: it builds
the request itself and sends it when its ``with`` block starts. The patched
helper redacts the request at that moment (the span opens then too) and
hands the redacted fields to the SDK's own helper, so the SDK still builds
the request (headers, ``output_format``). The event stream inside the SDK's
``MessageStream`` gets the same restore as ``create(stream=True)``, so its
events, ``text_stream``, snapshots and ``get_final_message()`` carry the
real values. The SDK's own tracing reads that snapshot for its span when its
``content_mode`` is ``"content"``; the snapshot is kept from it, so that span
gets no answer text, as for ``create(stream=True)``.

Besides the conversation itself (``messages``, ``system``, ``input``,
``instructions``) these request fields are redacted: ``prediction``, the
``variables`` of a stored ``prompt``, ``metadata``, the instructions for a
summary (Anthropic's ``compaction`` and ``context_management``), the end
user identifiers ``user`` and ``safety_identifier``, and ``prompt_cache_key``
(an identifier that is an email address is personal data too; an opaque id is
left as it is). They are redacted in ``extra_body``, too.

The patch is applied to one client object and the copies made from it.
Anthropic batch requests (``messages.batches.create``) are sent with one-way
masks instead of placeholders: a batch answer comes back in another call,
so it could not be restored. The first one logs a warning. OpenAI batches
are built from an uploaded JSONL file: ``files.create(purpose="batch")``
masks the content of each line the same way before the upload. A batch
file it cannot read, or with a line for an endpoint it does not know, is
not sent (``BatchFileError``). ``client.uploads`` sends a file in parts
as they are made, so it cannot be masked as a whole: a batch upload there
is refused (``BatchFileError``) with a pointer to ``files.create``.
The answers of the ``with_raw_response`` / ``with_streaming_response``
helpers are restored in what ``parse()`` returns, also the stream of a
streamed call. Their raw ``text``, ``json()`` and lines keep the placeholders.
"""

from __future__ import annotations

import functools
import inspect
import json
import logging
import os
from typing import Any, Callable, Iterable, Mapping, Sequence

from opentelemetry import trace

from taintward.sdk import _walk
from taintward.sdk.destinations import DEST_LLM
from taintward.sdk.instrumentation import GuardedCall
from taintward.sdk.integrations import Ward, _resolve
from taintward.sdk.integrations import _history as hist
from taintward.sdk.integrations._common import COUNT, llm_call
from taintward.sdk.integrations._payload import to_plain
from taintward.sdk.integrations._stream import (
    ChatChunks,
    CompletionChunks,
    GeminiChunks,
    NoCall,
    Pieces,
    StreamCall,
    clone,
    get,
    guard_raw,
    guard_stream,
    is_stream,
    json_format,
    put,
    set_usage,
)

log = logging.getLogger("taintward.sdk")

_PATCHED_MARK = "__taintward_patched__"

# Everything in a request that can hold the user's data, per API. The rest
# (model, temperature, tool schemas, ...) is passed through unchanged.
# These can say who the user is, and go to the provider too. Every request can
# have them: the SDKs send any field that is in ``extra_body``.
_BESIDE = ("metadata", "user", "safety_identifier", "prompt_cache_key")
_OPENAI_CHAT_FIELDS = ("messages", "prediction", *_BESIDE)
_OPENAI_RESPONSES_FIELDS = ("instructions", "input", "prompt", *_BESIDE)
_ANTHROPIC_FIELDS = ("system", "messages", "compaction", "context_management", *_BESIDE)
# The older completions API and moderations take plain text.
_OPENAI_COMPLETIONS_FIELDS = ("prompt", "suffix", *_BESIDE)
_OPENAI_MODERATION_FIELDS = _OPENAI_EMBEDDINGS_FIELDS = ("input", *_BESIDE)
# decisions: classification questions about an input, answered by a model.
_OPENAI_DECISION_FIELDS = ("input", "questions", *_BESIDE)


def _output_view(provider: str, resp: Any) -> Any:
    """Small, JSON-able view of a provider response for taint detection."""
    if provider == "openai.chat":
        choices = get(resp, "choices")
        if choices is not None:
            return [to_plain(get(c, "message", c)) for c in choices]
    if provider == "openai.responses":
        out = get(resp, "output")
        if out is not None:
            return [to_plain(o) for o in out]
    if provider == "anthropic":
        content = get(resp, "content")
        if content is not None:
            return [to_plain(b) for b in content]
    plain = to_plain(resp)
    return plain if isinstance(plain, (dict, list, str)) else str(plain)


def _usage_attrs(span, resp: Any) -> None:
    set_usage(span, get(resp, "usage"))


# --- streams ---------------------------------------------------------------

_RESPONSE_END = ("response.completed", "response.incomplete", "response.failed")


class _ResponseEvents:
    """Handler for OpenAI Responses API stream events.

    Every ``*.delta`` event with a text ``delta`` (not base64 audio) is
    restored piece by piece (``*arguments*`` ones as JSON), keyed by its item
    and part. Its ``*.done`` event gets the held end as one extra delta event
    first, and its full text restored. When a server leaves that event out,
    the held end comes before the next one that ends it.
    ``response.completed`` carries the whole response: it is recorded
    (placeholder version) and restored. ``keep``: see
    ``_Keeper``."""

    def __init__(self, pmap, *, json_text: bool = False, keep: _Keeper | None = None) -> None:
        self.keep = keep
        self.p = Pieces(pmap)
        self.json_content = json_text
        self.last: dict = {}
        self.final: Any = None
        self.usage: Any = None

    @staticmethod
    def _key(ev: Any, prefix: str) -> tuple:
        return (prefix, get(ev, "item_id"), get(ev, "output_index"),
                get(ev, "content_index"), get(ev, "summary_index"))

    def _extra(self, key: tuple, rest: str) -> list:
        if not rest or key not in self.last:
            return []
        ev = clone(self.last[key])
        put(ev, "delta", rest)
        return [ev]

    def item(self, ev: Any) -> list:
        t = get(ev, "type") or ""
        self.json_content = self.json_content or _json_response(get(ev, "response"))
        if self.keep is not None:
            if t == "response.created" or t in _RESPONSE_END:
                self.keep.answer(get(ev, "response"))
            elif t == "response.output_item.done":
                self.keep.answer({"output": [get(ev, "item")]})
        delta = get(ev, "delta")
        if t.endswith(".delta") and isinstance(delta, str) and t != "response.audio.delta":
            prefix = t[:-len(".delta")]
            key = self._key(ev, prefix)
            json_mode = "arguments" in prefix or (
                self.json_content and prefix == "response.output_text")
            ev = clone(ev)
            put(ev, "delta", self.p.push(key, delta, "json" if json_mode else "text"))
            self.last[key] = ev
            return [ev]
        out = []
        if t.endswith(".done"):
            item, key = t == "response.output_item.done", self._key(ev, t[:-len(".done")])
            out = self.end(lambda k: k == key or item and k[2] == key[2])
        elif t in _RESPONSE_END:  # not every server sends all ``*.done`` events
            out = self.end()
        elif not t.endswith(".added"):
            return [ev]
        whole = get(ev, "response") if t in _RESPONSE_END else None
        if whole is not None:
            self.final = _output_view("openai.responses", whole)
            self.usage = get(whole, "usage")
        ev = clone(ev)
        self.p.restore_full(ev, json_content=self.json_content)
        return [*out, ev]

    def end(self, which: Callable[[Any], bool] | None = None) -> list:
        """The held text of the texts that are complete, as delta events."""
        return [e for key in self.p.holding(which) for e in self._extra(key, self.p.flush(key))]

    def view(self) -> Any:
        if self.final is not None:
            return self.final
        return [{"type": k[0], "text": self.p.raw(k) or ""} for k in self.p.keys()]

    def annotate(self, span) -> None:
        set_usage(span, self.usage)


# content_block_delta type -> (field, mode)
_ANTHROPIC_DELTAS = {
    "text_delta": ("text", "text"),
    "input_json_delta": ("partial_json", "json"),
    "thinking_delta": ("thinking", "exact"),
    "compaction_delta": ("content", "exact"),
}


class _Blocks:
    """The content blocks of a streamed Anthropic answer, put together from
    the events: as the model wrote them, and as the application gets them."""

    def __init__(self, keep: _Keeper | None) -> None:
        self._keep = keep
        self.wrote: dict[int, dict] = {}
        self.gave: dict[int, dict] = {}
        self._signed = -1  # the last signed block

    def start(self, was: Any, now: Any) -> None:
        for blocks, ev in ((self.wrote, was), (self.gave, now)):
            block = to_plain(get(ev, "content_block"))
            blocks[get(ev, "index")] = dict(block) if isinstance(block, Mapping) else {}

    @staticmethod
    def add(blocks: dict[int, dict], ev: Any) -> None:
        block, delta = blocks.setdefault(get(ev, "index"), {}), get(ev, "delta")
        kind = get(delta, "type")
        if kind == "citations_delta":
            block["citations"] = [*(block.get("citations") or []), to_plain(get(delta, "citation"))]
        elif kind == "signature_delta":
            block["signature"] = get(delta, "signature")
        elif kind == "compaction_delta":
            block.update(content=get(delta, "content"), encrypted_content=get(delta, "encrypted_content"))
        elif kind in _ANTHROPIC_DELTAS:
            field = _ANTHROPIC_DELTAS[kind][0]
            block[field] = (block.get(field) or "") + (get(delta, field) or "")

    def stop(self, index: int) -> None:
        for blocks in (self.wrote, self.gave):
            text = blocks.get(index, {}).pop("partial_json", None)
            if text:
                try:
                    blocks[index]["input"] = json.loads(text)
                except ValueError:  # cut off: the application cannot send it back
                    blocks[index]["input"] = text
        if self._keep is not None and hist.has_signed([self.wrote.get(index)]):
            self._keep.parts(*self.lists(self._signed))
            self._signed = index

    def lists(self, after: int = -1) -> tuple[list[dict], list[dict]]:
        order = [i for i in sorted(self.wrote) if i > after]
        return [self.wrote[i] for i in order], [self.gave[i] for i in order]


class _AnthropicEvents:
    """Handler for Anthropic Messages stream events: text, tool input JSON
    and thinking deltas are restored piece by piece per content block; the
    held end goes out as one extra delta event before ``content_block_stop``.
    ``keep``: see ``_Keeper``."""

    def __init__(self, pmap, *, json_text: bool = False, keep: _Keeper | None = None) -> None:
        self.keep = keep
        self.message: Any = None
        self.whole = _Blocks(keep)
        self.p = Pieces(pmap)
        self.json_content = json_text
        self.text_mode = "json" if json_text else "text"
        self.last: dict = {}
        self.blocks: dict = {}
        self.usage: dict = {}

    def _usage(self, usage: Any) -> None:
        for f in ("input_tokens", "output_tokens"):
            v = get(usage, f)
            if isinstance(v, int):
                self.usage[f] = v

    def _extra(self, key: tuple, rest: str) -> list:
        if not rest or key not in self.last:
            return []
        ev = clone(self.last[key])
        put(get(ev, "delta"), key[1], rest)
        return [ev]

    def item(self, ev: Any) -> list:
        out, t = self._item(ev), get(ev, "type")
        if t == "content_block_start":
            self.whole.start(ev, out[0])
        elif t == "content_block_delta":
            self.whole.add(self.whole.wrote, ev)
        for new in out:
            if get(new, "type") == "content_block_delta":
                self.whole.add(self.whole.gave, new)
        if t == "content_block_stop":
            self.whole.stop(get(ev, "index"))
        elif t == "message_start":
            self.message = get(ev, "message")
        elif t == "message_stop" and self.keep is not None:
            self.keep.answer(self.message, *self.whole.lists())
        return out

    def _item(self, ev: Any) -> list:
        t, index = get(ev, "type"), get(ev, "index")
        if t == "message_start":
            msg = get(ev, "message")
            self._usage(get(msg, "usage"))
            if get(msg, "content"):
                ev = clone(ev)
                self.p.restore_full(get(get(ev, "message"), "content"), json_content=self.json_content)
        elif t == "content_block_start":
            ev = clone(ev)
            block = get(ev, "content_block")
            kind = get(block, "type")
            self.blocks[index] = (kind, get(block, "name"))
            if hist.is_summary(to_plain(block)):  # one that was asked for comes whole
                key = (index, "content")
                put(block, "content", self.p.push(key, get(block, "content"), "exact") + self.p.flush(key))
            elif kind in ("text", "thinking") and get(block, kind):
                put(block, kind, self.p.push((index, kind), get(block, kind),
                                             self.text_mode if kind == "text" else "exact"))
            else:  # it comes whole: the results of a tool that the provider runs
                self.p.restore_full(block, json_content=self.json_content)
        elif t == "content_block_delta":
            delta = get(ev, "delta")
            field, mode = _ANTHROPIC_DELTAS.get(get(delta, "type"), (None, None))
            if field == "text":
                mode = self.text_mode
            if get(delta, "type") == "citations_delta":
                ev = clone(ev)
                self.p.restore_full(get(get(ev, "delta"), "citation"))
            value = get(delta, field) if field else None
            if field and mode and isinstance(value, str) and value:
                key = (index, field)
                ev = clone(ev)
                value = self.p.push(key, value, mode)
                if field == "content":  # a summary is one piece: the SDK does not add up several
                    value += self.p.flush(key)
                put(get(ev, "delta"), field, value)
                self.last[key] = ev
        elif t == "content_block_stop":
            return [*self.end(lambda k: k[0] == index), ev]
        elif t in ("message_delta", "message_stop"):  # not every server sends the event before
            self._usage(get(ev, "usage"))
            return [*self.end(), ev]
        return [ev]

    def end(self, which: Callable[[Any], bool] | None = None) -> list:
        """The held text of the blocks that are complete, as delta events."""
        return [e for key in self.p.holding(which) for e in self._extra(key, self.p.flush(key))]

    def view(self) -> list:
        out = []
        for idx in sorted(set(self.blocks) | {k[0] for k in self.p.keys()}):
            kind, name = self.blocks.get(idx, (None, None))
            for field in ("text", "thinking", "content", "partial_json"):
                text = self.p.raw((idx, field))
                if text is None:
                    continue
                if field == "partial_json":
                    out.append({"type": kind or "tool_use", "name": name, "input": text})
                elif field == "content":
                    out.append({"type": "compaction", "content": text})
                else:
                    out.append({"type": field, field: text})
        return out

    def annotate(self, span) -> None:
        set_usage(span, self.usage)


def _stream_handler(provider: str, as_json: bool, pmap, keep: _Keeper):
    if provider == "openai.chat":
        return ChatChunks(pmap, json_content=as_json, remember=keep.parts)
    if provider == "openai.responses":
        return _ResponseEvents(pmap, json_text=as_json, keep=keep)
    if provider == "openai.completions":
        return CompletionChunks(pmap)
    if provider == "gemini":
        return GeminiChunks(pmap, json_content=as_json)
    return _AnthropicEvents(pmap, json_text=as_json, keep=keep)


def _anthropic_json(kwargs: dict) -> bool:
    """Does an Anthropic request ask for a JSON answer (``output_format`` or
    ``output_config.format``)? Its text is then restored JSON-escaped."""
    return json_format(kwargs.get("output_format")) or json_format(kwargs.get("output_config"))


def _json_response(answer: Any) -> bool:
    """Is this answer of the Responses API in JSON? It says so itself: the
    format can stand in a stored prompt, or in an earlier request."""
    return json_format(get(get(answer, "text"), "format"))


def _json_answer(provider: str, kwargs: dict, answer: Any = None) -> bool:
    """Does the request ask for a JSON answer? A program reads it, so it is
    restored like tool call arguments."""
    if provider == "openai.chat":
        return json_format(kwargs.get("response_format"))
    if provider == "openai.responses":
        return json_format(kwargs.get("text")) or _json_response(answer)
    if provider == "gemini":
        config = kwargs.get("config") or kwargs.get("generationConfig")
        kind = get(config, "responseMimeType") or get(config, "response_mime_type")
        return kind == "application/json"
    return provider == "anthropic" and _anthropic_json(kwargs)


def _extra_body(kwargs: dict) -> Mapping:
    """More fields of the request. The SDKs write them over the arguments."""
    extra = kwargs.get("extra_body")
    return extra if isinstance(extra, Mapping) else {}


def _with_fields(kwargs: dict, send: Mapping) -> dict:
    """The arguments with the redacted fields, each one where it was given."""
    extra = _extra_body(kwargs)
    if not extra.keys() & send.keys():
        return {**kwargs, **send}
    return {**kwargs, **{k: v for k, v in send.items() if k in kwargs or k not in extra},
            "extra_body": {**extra, **{k: v for k, v in send.items() if k in extra}}}


def _read(kwargs: dict, fields: Iterable[str]) -> dict:
    """The arguments with a list for each generator, or other iterable, in
    these fields. The SDKs take any, and a generator can be read only once."""
    return {k: _walk.read_items(v, every=True) if k in fields or k == "extra_body" else v
            for k, v in kwargs.items()}


def _guard_request(provider: str, system: str, fields: Iterable[str], kwargs: dict, ward: Ward,
                   pmap=None, *, framework: str | None = None, counts: bool = False,
                   history: hist.History | None = None, operation: str = "") -> GuardedCall:
    """The gate for one request. ``provider``: the format of the request.
    ``system``: where it goes ("litellm": to any provider). ``counts``: see
    ``History``. ``history``: one with the map in it. ``operation``: what the
    span says it is for."""
    model = str(kwargs.get("model", ""))
    given = {**kwargs, **_extra_body(kwargs)}
    content = {k: given[k] for k in fields if k in given}
    history = history or hist.History(
        pmap, to=system, steady=True if system == "anthropic" else hist.is_claude(model),
        after=hist.goes_on_from(provider, kwargs), keeps_system=provider == "anthropic",
        counts=counts, cut=bool(given.get("compaction")))
    request = hist.Request(content, history)
    call = llm_call(ward, model, framework or provider, system, content, history.pmap, redact=request.redact,
                    view=request.view, operation=operation or (COUNT if counts else "chat"))
    call.history = history
    return call


def _map_for(provider: str, kwargs: dict, ward: Ward) -> Any:
    return hist.map_for(ward, provider, kwargs)


def with_instruction(provider: str, content: dict, history: hist.History, ward: Ward) -> dict:
    """The redacted request fields plus one line that asks the model to copy
    the placeholders exactly (``ward.placeholder_instruction``). Returns
    ``content`` itself when nothing is added (no placeholders, or turned off)."""
    found = history.line(ward)
    if found is None:
        return content
    line, place = found
    if place is not None:
        return hist.with_note(content, line, place, inside=provider == "anthropic")
    if provider == "openai.chat":
        msgs = list(content.get("messages") or [])
        first = msgs[0] if msgs else None
        if (isinstance(first, Mapping) and first.get("role") in ("system", "developer")
                and isinstance(first.get("content"), str)):
            msgs[0] = {**first, "content": f"{first['content']}\n\n{line}"}
        else:
            msgs.insert(0, {"role": "system", "content": line})
        return {**content, "messages": msgs}
    if provider == "openai.responses":
        prev = content.get("instructions")
        return {**content, "instructions": f"{prev}\n\n{line}" if prev else line}
    if provider == "anthropic":
        prev = content.get("system")
        if isinstance(prev, str) and prev:
            new: Any = f"{prev}\n\n{line}"
        elif _walk.is_collection(prev):
            new = [*prev, {"type": "text", "text": line}]
        else:
            new = line
        return {**content, "system": new}
    if provider == "gemini":
        name = "system_instruction" if "system_instruction" in content else "systemInstruction"
        prev = content.get(name)
        if isinstance(prev, str):
            return {**content, name: f"{prev}\n\n{line}"}
        prev = prev if isinstance(prev, Mapping) else {}
        return {**content, name: {**prev, "parts": [*(prev.get("parts") or []), {"text": line}]}}
    return content


def _send_fields(provider: str, call: GuardedCall, ward: Ward) -> dict:
    """The redacted request fields to send (with the placeholder line)."""
    send = with_instruction(provider, call.kwargs, call.history, ward)
    if send is not call.kwargs:
        call.span.set_attribute("taintward.placeholders.instruction", True)
    return send


def _open_stream(provider: str, system: str, fields: tuple[str, ...], kwargs: dict,
                 ward: Ward, pmap, framework: str | None = None) -> tuple[StreamCall, dict]:
    """Open the span of a streamed request and redact it."""
    sc = StreamCall(_guard_request(provider, system, fields, kwargs, ward, pmap,
                                   framework=framework), ward, pmap)
    call = sc.enter()
    try:
        return sc, _send_fields(provider, call, ward)
    except BaseException as e:
        sc.end(None, exc=e, check=False)
        raise


def _is_raw(resp: Any) -> bool:
    """A raw response (``with_raw_response`` / ``with_streaming_response``):
    the SDK object that holds the HTTP response and parses it on ``parse()``."""
    return hasattr(resp, "http_response") and callable(getattr(resp, "parse", None))


def _parts(resp: Any, every: bool) -> list[list]:
    """The lists of parts in an answer: the content of a message, then
    LiteLLM's ``thinking_blocks`` of each choice. Not ``every``: a list
    without a signed part is left empty."""
    lists = [get(resp, "content"),
             *(get(get(c, "message"), "thinking_blocks") for c in get(resp, "choices") or [])]
    return [[to_plain(p) for p in parts or []] if every or hist.has_signed(parts) else []
            for parts in lists]


class _Keeper:
    """Remembers a streamed answer for the requests that go on from it.
    ``wrote``, ``gave``: its parts, see ``History.remember``."""

    def __init__(self, provider: str, kwargs: dict, history: hist.History) -> None:
        self.provider, self.kwargs, self.history = provider, kwargs, history

    def parts(self, wrote: Sequence[Any], gave: Sequence[Any]) -> None:
        """Some of the parts are complete."""
        self.history.remember(wrote, gave)

    def answer(self, answer: Any, wrote: Sequence[Any] = (), gave: Sequence[Any] = ()) -> None:
        """The provider may keep the conversation."""
        for id_ in hist.kept_as(self.provider, self.kwargs, answer):
            self.history.keep(id_, wrote, gave)
        self.history.keep_items(self.provider, self.kwargs, answer)


def restore_answer(history: hist.History, provider: str, kwargs: dict, resp: Any, ward: Ward, *,
                   span: Any = None, view: Any = None, copies: bool = False) -> Any:
    """Check a whole answer and put the real values back. ``history``,
    ``kwargs``: the request. ``copies``: into a copy, because the caller of
    the provider still reads its own object (LiteLLM's logging callbacks)."""
    pmap, kept = history.pmap, hist.kept_as(provider, kwargs, resp)
    wrote = gave = _parts(resp, bool(kept))
    if pmap is not None and pmap.can_restore():
        json_content = _json_answer(provider, kwargs, resp)
        hist.check_answer(pmap, _output_view(provider, resp) if view is None else view, span=span,
                          json_content=json_content, strict=getattr(ward, "placeholder_strict", False))
        resp = pmap.restore_inplace(clone(resp) if copies else resp, json_content=json_content)
    if any(wrote):
        gave = _parts(resp, bool(kept))
        for was, now in zip(wrote, gave):
            history.remember(was, now)
    for id_ in kept:
        history.keep(id_, wrote[0], gave[0])
    history.keep_items(provider, kwargs, resp)
    return resp


def _wrap_create(original: Callable, provider: str, system: str,
                 fields: tuple[str, ...], ward: Ward, *, framework: str | None = None,
                 is_async: bool | None = None, copies: bool = False, first: str = "",
                 with_map: bool = False, handler: Callable | None = None) -> Callable:
    """``copies``: see ``restore_answer``. ``first``: the name of an argument
    that can be given without it. ``with_map``: ``original`` gets the
    placeholder map, too. ``handler``: used in place of ``_stream_handler``."""
    if is_async is None:
        is_async = inspect.iscoroutinefunction(inspect.unwrap(original))

    def named(args: tuple, kwargs: dict) -> tuple[tuple, dict]:
        if first and args:
            args, kwargs = args[1:], {first: args[0], **kwargs}
        return args, _read(kwargs, fields)

    def guard(kwargs: dict, pmap) -> GuardedCall:
        return _guard_request(provider, system, fields, kwargs, ward, pmap, framework=framework)

    def finish(call: GuardedCall, kwargs: dict, resp: Any, pmap) -> Any:
        # Record first: the span keeps the placeholder version of the answer.
        view = _output_view(provider, resp)
        call.record_result(resp, view=view)
        _usage_attrs(call.span, resp)
        return restore_answer(call.history, provider, kwargs, resp, ward, span=call.span, view=view,
                              copies=copies)

    def request(call: GuardedCall) -> dict:
        return _send_fields(provider, call, ward)

    def ask(pmap: Any, args: tuple, kwargs: dict, fields: dict) -> Any:
        return original(*((pmap,) if with_map else ()), *args, **_with_fields(kwargs, fields))

    def open_stream(kwargs: dict, pmap) -> tuple[StreamCall, dict]:
        return _open_stream(provider, system, fields, kwargs, ward, pmap, framework)

    def stream(sc: StreamCall, kwargs: dict, resp: Any, pmap) -> Any:
        if _is_raw(resp):
            return guard_raw(resp, sc, lambda parsed: stream(sc, kwargs, parsed, pmap))
        if not is_stream(resp):  # a full answer after all
            try:
                resp = sc.run(finish, sc.call, {**kwargs, "stream": False}, resp, pmap)
            except BaseException as e:
                sc.end(None, exc=e, check=False)
                raise
            sc.end(None, check=False)
            return resp
        return guard_stream(resp, sc, (handler or _stream_handler)(
            provider, _json_answer(provider, kwargs), pmap, _Keeper(provider, kwargs, sc.call.history)))

    if is_async:
        @functools.wraps(original)
        async def acreate(*args, **kwargs):
            args, kwargs = named(args, kwargs)
            pmap = _map_for(provider, kwargs, ward)
            if kwargs.get("stream"):
                sc, send = open_stream(kwargs, pmap)
                try:
                    resp = await sc.arun(ask(pmap, args, kwargs, send))
                except BaseException as e:
                    sc.end(None, exc=e, check=False)
                    raise
                return stream(sc, kwargs, resp, pmap)
            with guard(kwargs, pmap) as call:
                resp = await ask(pmap, args, kwargs, request(call))
                if _is_raw(resp):
                    # The SDK keeps the parsed answer, so restoring it in
                    # place is what every later parse() returns.
                    parsed = resp.parse()
                    if inspect.isawaitable(parsed):
                        parsed = await parsed
                    finish(call, kwargs, parsed, pmap)
                    return resp
                resp = finish(call, kwargs, resp, pmap)
            return resp
        setattr(acreate, _PATCHED_MARK, True)
        return acreate

    @functools.wraps(original)
    def create(*args, **kwargs):
        args, kwargs = named(args, kwargs)
        pmap = _map_for(provider, kwargs, ward)
        if kwargs.get("stream"):
            sc, send = open_stream(kwargs, pmap)
            try:
                resp = sc.run(ask, pmap, args, kwargs, send)
            except BaseException as e:
                sc.end(None, exc=e, check=False)
                raise
            return stream(sc, kwargs, resp, pmap)
        with guard(kwargs, pmap) as call:
            resp = ask(pmap, args, kwargs, request(call))
            if _is_raw(resp):
                # The SDK keeps the parsed answer, so restoring it in place is
                # what every later parse() returns.
                finish(call, kwargs, resp.parse(), pmap)
                return resp
            resp = finish(call, kwargs, resp, pmap)
        return resp
    setattr(create, _PATCHED_MARK, True)
    return create


# --- What OpenAI keeps --------------------------------------------------------


def _wrap_look_up(original: Callable, name: str, ward: Ward) -> Callable:
    """A call that reads what OpenAI has kept: an answer, or a conversation
    and its items. ``name``: the argument with the id. It leads to the values,
    see ``History.keep``. Nothing but the id is sent, so there is no span."""
    provider = "openai.responses"

    def look_up(args: tuple, kwargs: dict) -> tuple[dict, Any]:
        request = {"conversation": kwargs[name] if name in kwargs else args[0] if args else None}
        return request, _map_for(provider, request, ward)

    def restored(request: dict, pmap: Any, out: Any) -> Any:
        if pmap is None or not pmap.can_restore():
            return out
        history = hist.History(pmap, to="openai", after=hist.goes_on_from(provider, request))
        if is_stream(out):
            return guard_stream(out, StreamCall(NoCall(), ward, pmap), _stream_handler(
                provider, False, pmap, _Keeper(provider, request, history)))
        if get(out, "object") == "response":
            return restore_answer(history, provider, request, out, ward)
        return _restored_pages(out, pmap)

    if inspect.iscoroutinefunction(inspect.unwrap(original)):
        @functools.wraps(original)
        async def aread(*args, **kwargs):
            request, pmap = look_up(args, kwargs)
            out = await original(*args, **kwargs)
            if not _is_raw(out):
                return restored(request, pmap, out)
            parsed = out.parse()  # the SDK keeps it, see ``_wrap_create``
            if inspect.isawaitable(parsed):
                parsed = await parsed
            restored(request, pmap, parsed)
            return out
        setattr(aread, _PATCHED_MARK, True)
        return aread

    @functools.wraps(original)
    def read(*args, **kwargs):
        request, pmap = look_up(args, kwargs)
        out = original(*args, **kwargs)
        if not _is_raw(out):
            return restored(request, pmap, out)
        restored(request, pmap, out.parse())
        return out
    setattr(read, _PATCHED_MARK, True)
    return read


def _restored_pages(page: Any, pmap: Any) -> Any:
    """What OpenAI has kept, with the real values. Of a list, this is one
    page: the next ones get them, too."""
    fetch = getattr(page, "_get_page", None)
    if fetch is not None:  # the async client: the first page is still to come
        async def first_page() -> Any:
            return _restored_pages(await fetch(), pmap)
        page._get_page = first_page
        return page
    pmap.restore_inplace(page)
    following = getattr(page, "get_next_page", None)
    if following is None:
        return page
    if inspect.iscoroutinefunction(following):
        async def get_next_page() -> Any:
            return _restored_pages(await following(), pmap)
    else:
        def get_next_page() -> Any:  # type: ignore[misc]
            return _restored_pages(following(), pmap)
    object.__setattr__(page, "get_next_page", get_next_page)  # it is a pydantic object
    return page


def _patch_kept(client: Any, ward: Ward) -> None:
    """OpenAI's conversations, and answers that are asked for later."""
    conversations = _sub(client, "conversations")
    calls = [(conversations, ("create", "update"), ("retrieve",), "conversation_id"),
             (_sub(conversations, "items"), ("create",), ("retrieve", "list", "delete"), "conversation_id")]
    for responses in (_sub(client, "responses"), _sub(client, "beta", "responses")):
        calls += [(responses, (), ("retrieve", "cancel"), "response_id"),
                  (_sub(responses, "input_items"), (), ("list",), "response_id")]
    for resource, sends, reads, name in calls:
        for method in (*sends, *reads):
            original = getattr(resource, method, None)
            if original is None or getattr(original, _PATCHED_MARK, False):
                continue
            setattr(resource, method, _wrap_look_up(original, name, ward) if method in reads else _wrap_create(
                original, "openai.conversations", "openai", ("items", *_BESIDE), ward, first=name))


# --- Anthropic messages.stream() ---------------------------------------------


class _MessageStreamManager:
    """What a protected client's ``messages.stream()`` returns. ``with`` sends
    the redacted request and gives the SDK's own ``MessageStream``."""

    def __init__(self, start: Callable[[], Any]) -> None:
        self._start = start
        self._stream: Any = None

    def __enter__(self) -> Any:
        self._stream = self._start()
        return self._stream

    def __exit__(self, *exc: Any) -> None:
        if self._stream is not None:
            self._stream.close()


class _AsyncMessageStreamManager:
    """The async client's version: ``async with``."""

    def __init__(self, start: Callable[[], Any]) -> None:
        self._start = start
        self._stream: Any = None

    async def __aenter__(self) -> Any:
        self._stream = await self._start()
        return self._stream

    async def __aexit__(self, *exc: Any) -> None:
        if self._stream is not None:
            await self._stream.close()


def _guard_message_stream(sc: StreamCall, ms: Any, kwargs: dict, pmap) -> Any:
    """Restore the events the SDK's ``MessageStream`` reads, and keep its
    snapshot (real values) out of the SDK's own span."""
    raw = getattr(ms, "_raw_stream", None)
    if raw is None or not is_stream(raw):
        # Not the SDK layout this was written for: the request was redacted,
        # but the answer keeps its placeholders.
        log.warning("taintward: cannot restore Anthropic messages.stream() answers "
                    "with this SDK version; they keep their placeholders")
        sc.end(None, check=False)
        return ms
    guarded = guard_stream(raw, sc, _stream_handler(
        "anthropic", _json_answer("anthropic", kwargs), pmap, _Keeper("anthropic", kwargs, sc.call.history)))
    if guarded is not raw:
        ms._raw_stream = guarded
    try:
        from anthropic.lib._tracing import withhold_message_snapshot
    except ImportError:  # an SDK without tracing of its own
        return ms
    withhold_message_snapshot(raw)
    return ms


def _wrap_message_stream(original: Callable, ward: Ward, is_async: bool) -> Callable:
    provider = system = "anthropic"

    def open_(args: tuple, kwargs: dict) -> tuple[StreamCall, Any, Any]:
        kwargs = _read(kwargs, _ANTHROPIC_FIELDS)
        pmap = _map_for(provider, kwargs, ward)
        sc, send = _open_stream(provider, system, _ANTHROPIC_FIELDS, kwargs, ward, pmap)
        try:
            manager = sc.run(original, *args, **_with_fields(kwargs, send))
        except BaseException as e:
            sc.end(None, exc=e, check=False)
            raise
        return sc, manager, pmap

    if is_async:
        @functools.wraps(original)
        def astream(*args, **kwargs):
            async def start():
                sc, manager, pmap = open_(args, kwargs)
                try:
                    ms = await sc.arun(manager.__aenter__())
                except BaseException as e:
                    sc.end(None, exc=e, check=False)
                    raise
                return _guard_message_stream(sc, ms, kwargs, pmap)
            return _AsyncMessageStreamManager(start)
        setattr(astream, _PATCHED_MARK, True)
        return astream

    @functools.wraps(original)
    def stream(*args, **kwargs):
        def start():
            sc, manager, pmap = open_(args, kwargs)
            try:
                ms = sc.run(manager.__enter__)
            except BaseException as e:
                sc.end(None, exc=e, check=False)
                raise
            return _guard_message_stream(sc, ms, kwargs, pmap)
        return _MessageStreamManager(start)
    setattr(stream, _PATCHED_MARK, True)
    return stream


def _patch_message_stream(resource: Any, ward: Ward) -> bool:
    original = getattr(resource, "stream", None) if resource is not None else None
    if original is None or getattr(original, _PATCHED_MARK, False):
        return False
    is_async = inspect.iscoroutinefunction(inspect.unwrap(resource.create))
    resource.stream = _wrap_message_stream(original, ward, is_async)
    return True


def _wrap_embeddings(original: Callable, ward: Ward) -> Callable:
    from taintward.sdk.integrations._embed import embed_async, embed_sync

    def request(kwargs: dict) -> tuple[str, dict]:
        given = {**kwargs, **_extra_body(kwargs)}
        return str(kwargs.get("model", "")), {
            k: given[k] for k in _OPENAI_EMBEDDINGS_FIELDS if given.get(k) is not None}

    if inspect.iscoroutinefunction(inspect.unwrap(original)):
        @functools.wraps(original)
        async def acreate(*args, **kwargs):
            return await embed_async(ward, "openai", "openai", *request(kwargs),
                                     lambda sent: original(*args, **_with_fields(kwargs, sent)))
        setattr(acreate, _PATCHED_MARK, True)
        return acreate

    @functools.wraps(original)
    def create(*args, **kwargs):
        return embed_sync(ward, "openai", "openai", *request(kwargs),
                          lambda sent: original(*args, **_with_fields(kwargs, sent)))
    setattr(create, _PATCHED_MARK, True)
    return create


def _patch_embeddings(resource: Any, ward: Ward) -> bool:
    original = getattr(resource, "create", None) if resource is not None else None
    if original is None or getattr(original, _PATCHED_MARK, False):
        return False
    resource.create = _wrap_embeddings(original, ward)
    return True


def _wrap_one_way(original: Callable, provider: str, system: str, fields: tuple[str, ...], ward: Ward,
                  operation: str, *, framework: str | None = None, masks: bool = False) -> Callable:
    """Calls whose answer holds none of the sent text (token counting,
    moderation) still send it to the provider: redact it the same way, with
    no placeholder line. Nothing is restored. ``masks``: for a text that is
    not read by a model."""
    def guard(kwargs: dict) -> tuple[dict, GuardedCall]:
        kwargs = _read(kwargs, fields)
        pmap = None if masks else _map_for(provider, kwargs, ward)
        return kwargs, _guard_request(provider, system, fields, kwargs, ward, pmap, framework=framework,
                                      counts=True, operation=operation)

    if inspect.iscoroutinefunction(inspect.unwrap(original)):
        @functools.wraps(original)
        async def asend(*args, **kwargs):
            kwargs, call = guard(kwargs)
            with call:
                return await original(*args, **_with_fields(kwargs, call.kwargs))
        setattr(asend, _PATCHED_MARK, True)
        return asend

    @functools.wraps(original)
    def send(*args, **kwargs):
        kwargs, call = guard(kwargs)
        with call:
            return original(*args, **_with_fields(kwargs, call.kwargs))
    setattr(send, _PATCHED_MARK, True)
    return send


def _patch_one_way(resource: Any, method: str, provider: str, system: str, fields: tuple[str, ...],
                   ward: Ward, operation: str = COUNT, *, masks: bool = False) -> bool:
    """Patch ``resource.method`` with ``_wrap_one_way``."""
    original = getattr(resource, method, None) if resource is not None else None
    if original is None or getattr(original, _PATCHED_MARK, False):
        return False
    try:
        setattr(resource, method, _wrap_one_way(original, provider, system, fields, ward, operation, masks=masks))
    except Exception:  # noqa: BLE001 - a resource that cannot be patched
        log.warning("taintward: could not patch %s; it sends text unredacted", method)
        return False
    return True


def _sub(obj: Any, *names: str) -> Any:
    """``obj.a.b...``, or None when any part is missing or fails to load."""
    for name in names:
        if obj is None:
            return None
        try:
            obj = getattr(obj, name, None)
        except Exception:  # noqa: BLE001 - an SDK part that cannot load
            return None
    return obj


def _warn_batch_once(warned: list, what: str) -> None:
    if not warned:
        warned.append(True)
        log.warning("taintward: %s are sent with one-way masks ([PII], [SECRET]), not "
                    "placeholders: a batch answer cannot be restored", what)


def _batch_call(what: str, provider: str, system: str, ward: Ward,
                content: list[dict]) -> GuardedCall:
    """One guarded call over the content fields of every request in a batch,
    redacted with one-way masks (no placeholder map)."""
    def redact(value: Any, destination: str) -> Any:
        return [{k: hist.redact_field(k, v, destination) for k, v in item.items()} for item in value]
    return GuardedCall(
        f"batch {what}", destination=DEST_LLM, jurisdiction=ward.llm_jurisdiction,
        tracer=ward.tracer, kwargs={"requests": content}, redact=redact,
        input_attr="gen_ai.input.messages", output_attr="gen_ai.output.messages",
        input_view=lambda _a, kw: kw, kind=trace.SpanKind.CLIENT,
        attributes={"gen_ai.operation.name": "batch", "gen_ai.provider.name": system,
                    "taintward.framework": provider})


def _wrap_batches_create(original: Callable, provider: str, system: str,
                         fields: tuple[str, ...], ward: Ward, what: str) -> Callable:
    """A batch answer comes back later, in another call, so it could not be
    restored: placeholders would stay in it. The requests are sent with
    one-way masks instead, and the first call says so."""
    warned: list[bool] = []

    def guard(kwargs: dict) -> tuple[GuardedCall, Callable[[], dict]]:
        _warn_batch_once(warned, f"{what} requests")
        given = _read({**kwargs, **_extra_body(kwargs)}, ("requests",))
        requests = [to_plain(r) for r in given.get("requests") or []]
        content = [{k: p[k] for k in fields if k in p}
                   for p in ((r.get("params") or {}) if isinstance(r, Mapping) else {}
                             for r in requests)]
        call = _batch_call(what, provider, system, ward, content)

        def send() -> dict:
            out = [{**r, "params": {**r["params"], **redacted}}
                   if isinstance(r, Mapping) and isinstance(r.get("params"), Mapping) else r
                   for r, redacted in zip(requests, call.kwargs["requests"])]
            return _with_fields(kwargs, {"requests": out, **{
                k: hist.redact_field(k, given[k], DEST_LLM) for k in _BESIDE if k in given}})
        return call, send

    if inspect.iscoroutinefunction(inspect.unwrap(original)):
        @functools.wraps(original)
        async def acreate(*args, **kwargs):
            call, send = guard(kwargs)
            with call:
                return await original(*args, **send())
        setattr(acreate, _PATCHED_MARK, True)
        return acreate

    @functools.wraps(original)
    def create(*args, **kwargs):
        call, send = guard(kwargs)
        with call:
            return original(*args, **send())
    setattr(create, _PATCHED_MARK, True)
    return create


def _patch_batches(resource: Any, provider: str, system: str, fields: tuple[str, ...],
                   ward: Ward, what: str) -> None:
    batches = getattr(resource, "batches", None) if resource is not None else None
    original = getattr(batches, "create", None)
    if batches is None or original is None or getattr(original, _PATCHED_MARK, False):
        return
    try:
        batches.create = _wrap_batches_create(original, provider, system, fields, ward, what)
    except Exception:  # noqa: BLE001 - a resource that cannot be patched
        log.warning("taintward: could not patch %s.create; batch requests are not "
                    "redacted", what)


# An OpenAI batch is a JSONL file uploaded with files.create(purpose="batch"):
# one request per line, {"custom_id", "method", "url", "body"}. The url says
# which fields of the body are content.
_OPENAI_BATCH_FIELDS: dict[str, tuple[str, ...]] = {
    "/v1/chat/completions": _OPENAI_CHAT_FIELDS,
    "/v1/responses": _OPENAI_RESPONSES_FIELDS,
    "/v1/embeddings": _OPENAI_EMBEDDINGS_FIELDS,
    "/v1/completions": _OPENAI_COMPLETIONS_FIELDS,
    "/v1/moderations": _OPENAI_MODERATION_FIELDS,
}


class BatchFileError(ValueError):
    """A batch file Taintward cannot read. It is not sent: sending it as it is
    would send its content unredacted."""


def _read_upload(file: Any) -> tuple[str, bytes, tuple]:
    """(file name, bytes, the rest of a tuple form) of any file form the
    OpenAI SDK takes: bytes, a path, an open file, or (name, content, ...)."""
    name, rest, in_tuple = "", (), isinstance(file, tuple) and len(file) >= 2
    if in_tuple:
        name, rest, file = str(file[0] or ""), tuple(file[2:]), file[1]
    data: Any = None
    if in_tuple and isinstance(file, str):
        data = file  # text content in the tuple form
    elif isinstance(file, (bytes, bytearray, memoryview)):
        data = bytes(file)
    elif isinstance(file, os.PathLike):
        with open(os.fspath(file), "rb") as fh:
            data = fh.read()
        name = name or os.path.basename(os.fspath(file))
    elif callable(getattr(file, "read", None)):
        data = file.read()
        name = name or os.path.basename(str(getattr(file, "name", "") or ""))
    if isinstance(data, str):
        data = data.encode("utf-8")
    if isinstance(data, (bytes, bytearray)):
        return name or "batch.jsonl", bytes(data), rest
    raise BatchFileError(f"taintward: cannot read a batch file given as {type(file).__name__}; "
                         "it was not sent")


def _parse_batch_file(data: bytes) -> list[dict]:
    try:
        lines = data.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        raise BatchFileError("taintward: the batch file is not UTF-8 text; it was not sent") from None
    requests = []
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except (ValueError, RecursionError):
            raise BatchFileError(f"taintward: line {n} of the batch file is not JSON; "
                                 "the file was not sent") from None
        url = item.get("url") if isinstance(item, dict) else None
        if not isinstance(item, dict) or not isinstance(item.get("body"), dict):
            raise BatchFileError(f"taintward: line {n} of the batch file has no request body; "
                                 "the file was not sent")
        if url not in _OPENAI_BATCH_FIELDS:
            raise BatchFileError(f"taintward: line {n} of the batch file is for {url!r}, an "
                                 "endpoint Taintward does not know; the file was not sent")
        requests.append(item)
    return requests


def _json_line(value: dict) -> bytes:
    try:
        return json.dumps(value, ensure_ascii=False).encode() + b"\n"
    except UnicodeEncodeError:  # half an emoji: only an escape can hold it
        return json.dumps(value).encode() + b"\n"


def _wrap_files_create(original: Callable, ward: Ward) -> Callable:
    """Mask the requests of a batch file before it is uploaded. Files for
    other purposes are passed through."""
    warned: list[bool] = []

    def guard(kwargs: dict) -> tuple[GuardedCall, Callable[[], dict]] | None:
        if kwargs.get("purpose") != "batch" or "file" not in kwargs:
            return None
        name, data, rest = _read_upload(kwargs["file"])
        requests = _parse_batch_file(data)
        _warn_batch_once(warned, "OpenAI batch files")
        content = [{k: r["body"][k] for k in _OPENAI_BATCH_FIELDS[r["url"]] if k in r["body"]}
                   for r in requests]
        call = _batch_call("files", "openai.batch", "openai", ward, content)

        def send() -> dict:
            lines = [{**r, "body": {**r["body"], **masked}}
                     for r, masked in zip(requests, call.kwargs["requests"])]
            return {**kwargs, "file": (name, b"".join(map(_json_line, lines)), *rest)}
        return call, send

    if inspect.iscoroutinefunction(inspect.unwrap(original)):
        @functools.wraps(original)
        async def acreate(*args, **kwargs):
            guarded = guard(kwargs)
            if guarded is None:
                return await original(*args, **kwargs)
            call, send = guarded
            with call:
                return await original(*args, **send())
        setattr(acreate, _PATCHED_MARK, True)
        return acreate

    @functools.wraps(original)
    def create(*args, **kwargs):
        guarded = guard(kwargs)
        if guarded is None:
            return original(*args, **kwargs)
        call, send = guarded
        with call:
            return original(*args, **send())
    setattr(create, _PATCHED_MARK, True)
    return create


def _wrap_uploads_create(original: Callable) -> Callable:
    """``client.uploads`` sends a file in parts, each one as soon as it is
    made, so a batch file cannot be masked as a whole first. A batch file
    is at most 200 MB and ``files.create`` takes up to 512 MB, so a batch
    upload is refused with a pointer there (it masks the file)."""
    def check(kwargs: dict) -> None:
        if kwargs.get("purpose") == "batch":
            raise BatchFileError(
                "taintward: a batch file uploaded in parts with client.uploads cannot be "
                "masked; upload it with client.files.create(file=..., purpose=\"batch\"), "
                "which masks it. Nothing was sent")

    if inspect.iscoroutinefunction(inspect.unwrap(original)):
        @functools.wraps(original)
        async def acreate(*args, **kwargs):
            check(kwargs)
            return await original(*args, **kwargs)
        setattr(acreate, _PATCHED_MARK, True)
        return acreate

    @functools.wraps(original)
    def create(*args, **kwargs):
        check(kwargs)
        return original(*args, **kwargs)
    setattr(create, _PATCHED_MARK, True)
    return create


def _patch_batch_files(files: Any, ward: Ward) -> None:
    original = getattr(files, "create", None) if files is not None else None
    if original is None or getattr(original, _PATCHED_MARK, False):
        return
    try:
        files.create = _wrap_files_create(original, ward)
    except Exception:  # noqa: BLE001 - a resource that cannot be patched
        log.warning("taintward: could not patch files.create; batch files are not redacted")


def _patch_copies(client: Any, protect: Callable, ward: Ward) -> None:
    """``client.with_options(...)`` and ``client.copy(...)`` build a new
    client object. Protect that one too: it was sending everything raw."""
    for name in ("copy", "with_options"):
        original = getattr(client, name, None)
        if original is None or getattr(original, _PATCHED_MARK, False):
            continue

        @functools.wraps(original)
        def derived(*args, _original=original, **kwargs):
            return protect(_original(*args, **kwargs), ward=ward)
        setattr(derived, _PATCHED_MARK, True)
        try:
            setattr(client, name, derived)
        except Exception:  # noqa: BLE001 - a client that cannot be patched
            log.warning("taintward: could not patch %s() on %s; a client made with it "
                        "is not protected", name, type(client).__name__)


def _patch(resource: Any, provider: str, system: str, fields: tuple[str, ...],
           ward: Ward, names: tuple[str, ...] = ("create", "parse")) -> bool:
    """Patch ``create`` and ``parse`` (which sends its own request)."""
    if resource is None:
        return False
    patched = False
    for name in names:
        original = getattr(resource, name, None)
        if original is None or getattr(original, _PATCHED_MARK, False):
            continue
        setattr(resource, name, _wrap_create(original, provider, system, fields, ward))
        patched = True
    return patched


def protect_openai(client: Any, *, ward: Ward | None = None) -> Any:
    """Patch an ``openai.OpenAI`` / ``openai.AsyncOpenAI`` instance in place
    and return it. Safe to call twice (the second call does nothing).

    Covered: chat completions and responses (also under ``client.beta``),
    the conversations that OpenAI keeps, the older completions API,
    embeddings, moderations, decisions, responses compaction and input token
    counting, and batch files. Assistants, threads, vector stores, files for
    other purposes, audio, images, video, realtime and websockets are not;
    see the threat model.
    """
    w = ward or _resolve(None, None)
    chat = getattr(client, "chat", None)
    patched = _patch(getattr(chat, "completions", None), "openai.chat", "openai",
                     _OPENAI_CHAT_FIELDS, w)
    patched |= _patch(getattr(client, "responses", None), "openai.responses", "openai",
                      _OPENAI_RESPONSES_FIELDS, w)
    patched |= _patch_embeddings(getattr(client, "embeddings", None), w)
    patched |= _patch(_sub(client, "completions"), "openai.completions", "openai",
                      _OPENAI_COMPLETIONS_FIELDS, w)
    # The beta namespace has its own copies of the same endpoints.
    _patch(_sub(client, "beta", "chat", "completions"), "openai.chat", "openai",
           _OPENAI_CHAT_FIELDS, w)
    _patch(_sub(client, "beta", "responses"), "openai.responses", "openai",
           _OPENAI_RESPONSES_FIELDS, w)
    for responses in (_sub(client, "responses"), _sub(client, "beta", "responses")):
        _patch(responses, "openai.responses", "openai", _OPENAI_RESPONSES_FIELDS, w, ("compact",))
        _patch_one_way(_sub(responses, "input_tokens"), "count", "openai.responses", "openai",
                       _OPENAI_RESPONSES_FIELDS, w)
    _patch_one_way(_sub(client, "moderations"), "create", "openai.moderations", "openai",
                   _OPENAI_MODERATION_FIELDS, w, "moderation")
    _patch_one_way(_sub(client, "decisions"), "create", "openai.decisions", "openai",
                   _OPENAI_DECISION_FIELDS, w, "decision")
    # The requests are in a file (see ``_patch_batch_files``).
    _patch_one_way(_sub(client, "batches"), "create", "openai.batches", "openai", _BESIDE, w, "batch", masks=True)
    if not patched and not _already(client, "openai"):
        raise TypeError("client has no chat.completions.create or responses.create")
    # New metadata for an answer that OpenAI keeps.
    _patch_one_way(_sub(client, "chat", "completions"), "update", "openai.chat", "openai", _BESIDE, w, "chat", masks=True)
    _patch_kept(client, w)
    _patch_batch_files(getattr(client, "files", None), w)
    uploads = getattr(client, "uploads", None)
    original = getattr(uploads, "create", None)
    if uploads is not None and original is not None and not getattr(original, _PATCHED_MARK, False):
        try:
            uploads.create = _wrap_uploads_create(original)
        except Exception:  # noqa: BLE001 - a resource that cannot be patched
            log.warning("taintward: could not patch uploads.create; batch files sent "
                        "in parts are not refused")
    _patch_copies(client, protect_openai, w)
    return client


def protect_anthropic(client: Any, *, ward: Ward | None = None) -> Any:
    """Patch an ``anthropic.Anthropic`` / ``anthropic.AsyncAnthropic``
    instance in place and return it: ``create``, ``parse``, ``stream`` and
    ``count_tokens`` of ``client.messages`` and of ``client.beta.messages``."""
    w = ward or _resolve(None, None)
    messages = getattr(client, "messages", None)
    patched = _patch(messages, "anthropic", "anthropic", _ANTHROPIC_FIELDS, w)
    if patched or _already(client, "anthropic"):
        patched |= _patch_message_stream(messages, w)
    if not patched and not _already(client, "anthropic"):
        raise TypeError("client has no messages.create")
    _patch_one_way(messages, "count_tokens", "anthropic", "anthropic", _ANTHROPIC_FIELDS, w)
    _patch_batches(messages, "anthropic", "anthropic", _ANTHROPIC_FIELDS, w, "messages.batches")
    # The beta namespace is a second set of the same endpoints.
    try:
        beta = getattr(getattr(client, "beta", None), "messages", None)
    except Exception:  # noqa: BLE001 - an SDK without it
        beta = None
    if beta is not None:
        if _patch(beta, "anthropic", "anthropic", _ANTHROPIC_FIELDS, w):
            _patch_message_stream(beta, w)
        _patch_one_way(beta, "count_tokens", "anthropic", "anthropic", _ANTHROPIC_FIELDS, w)
        _patch_batches(beta, "anthropic", "anthropic", _ANTHROPIC_FIELDS, w,
                       "beta.messages.batches")
    _patch_copies(client, protect_anthropic, w)
    return client


def _already(client: Any, kind: str) -> bool:
    if kind == "openai":
        res = [getattr(getattr(client, "chat", None), "completions", None),
               getattr(client, "responses", None)]
    else:
        res = [getattr(client, "messages", None)]
    return any(getattr(getattr(r, "create", None), _PATCHED_MARK, False) for r in res)


__all__ = ["BatchFileError", "protect_openai", "protect_anthropic"]
