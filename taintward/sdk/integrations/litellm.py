"""LiteLLM adapter: the Python SDK and the proxy (as a guardrail).

SDK. ``protect_litellm()`` patches the functions of ``litellm`` that send text
to a model in place: ``completion``, ``responses`` and others, see there. Call
them as ``litellm.completion(...)``: a name that your own module imported
before the patch is not covered. LiteLLM's other ways to them (its client
class, routers, retries) are. Each request is redacted for the ``llm``
destination, with the ids of the end user next to the text, and recorded as a
``chat <model>`` span, the same way as ``protect_openai``. With placeholders
on, the caller gets a restored copy of the answer: message text and tool call
arguments get the real values back. LiteLLM's own response
object is not changed: its logging callbacks read it after the call returns
(in a thread or a background task), so they must see the placeholders. With
``stream=True`` each chunk is handed out as a restored copy (a placeholder
split across chunks is restored whole), and LiteLLM's own copies of the
chunks keep the placeholders too.
``litellm.embedding`` / ``litellm.aembedding`` are patched too: their input
is masked for the ``rag`` destination (see ``_embed.py``).

Proxy. ``TaintwardGuardrail`` is a LiteLLM custom guardrail. In the proxy
config::

    guardrails:
      - guardrail_name: taintward
        litellm_params:
          guardrail: taintward.sdk.integrations.litellm.TaintwardGuardrail
          mode: [pre_call, post_call]
          default_on: true

``pre_call`` redacts the request before it goes to the provider and records
the span; ``post_call`` restores the placeholders in the answer, so the
client gets real values and the provider never sees them. That is so for
``/v1/chat/completions``, ``/v1/responses``, ``/v1/messages``,
``/v1/completions``, Gemini's own API and images (``_FORMATS``). A request to
any other endpoint is redacted one way: nothing in its answer could be
restored. The hook returns a restored copy, so the proxy's logging keeps the
placeholders. A streamed answer is restored chunk by chunk
(``async_post_call_streaming_iterator_hook``).
Each request has its own placeholder map, kept in memory between the two
hooks (at most ``max_pending`` requests, oldest dropped first) and never sent
anywhere.
"""

from __future__ import annotations

import contextlib
import dataclasses
import functools
import inspect
import sys
import threading
import uuid
from collections import OrderedDict
from typing import Any, Callable

import litellm
from litellm.integrations.custom_guardrail import CustomGuardrail

from taintward.sdk.destinations import DEST_LLM
from taintward.sdk.integrations import Ward, _resolve
from taintward.sdk.integrations import _history as hist
from taintward.sdk.integrations._common import COUNT, Requests
from taintward.sdk.integrations._history import History
from taintward.sdk.integrations._settings import redact_field
from taintward.sdk.integrations._stream import ServerEvents, get
from taintward.sdk.integrations.llm_clients import (
    _extra_body,
    _guard_request,
    _json_answer,
    _Keeper,
    _map_for,
    _send_fields,
    _stream_handler,
    _with_fields,
    _wrap_create,
    _wrap_files_create,
    _wrap_one_way,
    restore_answer,
)

_MARK = "__taintward_patched__"

# What a request holds of the user's data, by its format (as in llm_clients).
# LiteLLM keeps the ``metadata`` of the others for itself.
_USER = ("user", "safety_identifier", "prompt_cache_key")
_FIELDS: dict[str, tuple[str, ...]] = {name: (*fields, *_USER) for name, fields in {
    "openai.chat": ("messages", "prediction"),
    "openai.responses": ("instructions", "input", "prompt"),
    "openai.completions": ("prompt", "suffix"),
    "anthropic": ("system", "messages", "compaction", "context_management"),
    "gemini": ("systemInstruction", "system_instruction", "contents"),
    "images": ("messages", "prompt"),
    "rerank": ("query", "documents"),
}.items()}
_WITH_METADATA = ("openai.responses", "anthropic")

# The functions of the SDK, by the format of their request. Most have an async
# one next to them, with an "a" in front of the name.
_FUNCTIONS = {
    "completion": "openai.chat", "text_completion": "openai.completions",
    "responses": "openai.responses", "compact_responses": "openai.responses",
    "anthropic_messages": "anthropic", "anthropic_messages_handler": "anthropic",
    "image_generation": "images", "image_edit": "images", "rerank": "rerank",
}
# Nothing of the request comes back in their answers: what each is for, its
# fields, and if they get masks, because no model reads the text.
_ONE_WAY = {
    "moderation": ("moderation", ("input", *_USER), False),
    "acount_tokens": (COUNT, ("system", "messages", *_USER), False),
    "speech": ("text_to_speech", ("input", "instructions", *_USER), True),
}


# --- SDK ---------------------------------------------------------------------


@dataclasses.dataclass
class _Sent:
    """A call on its way: its redacted request."""

    pmap: Any
    kwargs: dict
    llm: Any = None


# LiteLLM's functions call each other: responses() is answered by completion()
# for most providers, a retry or a fallback calls the function again.
_REQUESTS = Requests("taintward_litellm")
_TEXTS = tuple(dict.fromkeys(f for fields in _FIELDS.values() for f in (*fields, "metadata")))


def _is_part(kwargs: dict) -> bool:
    """Is this call a part of another one? Then its request is redacted. One
    that a callback of the application makes is not."""
    given = {**kwargs, **_extra_body(kwargs)}
    given = {k: given[k] for k in _TEXTS if given.get(k) is not None}
    return any(all(v == sent.kwargs.get(k) for k, v in given.items()) for sent in _REQUESTS.on_the_way()
               ) or _REQUESTS.has(None, given)


def _names(mod: Any, name: str) -> list[str]:
    """The arguments that a function also takes without a name, in order. Some
    async functions don't tell: they hand all to the one without the "a"."""
    for fn in filter(None, (getattr(mod, name, None), getattr(mod, name[1:], None))):
        with contextlib.suppress(TypeError, ValueError):
            names = [p.name for p in inspect.signature(fn).parameters.values() if p.kind is p.POSITIONAL_OR_KEYWORD]
            if names:
                return names
    return ["model", "messages"]


def _guard(original: Callable, names: list[str], make: Callable[[Callable, bool], Callable]) -> Callable:
    """The function that takes the place of ``original``. ``make`` puts the
    gate around what sends: a function that gets the map and the request."""
    def named(args: tuple, kwargs: dict) -> dict:
        if len(args) > len(names):
            raise TypeError(f"{original.__name__}() takes {len(names)} arguments without a name, got {len(args)}")
        return {**dict(zip(names, args)), **kwargs}

    if inspect.iscoroutinefunction(inspect.unwrap(original)):
        async def asend(pmap, **kwargs):
            with _REQUESTS.add(_Sent(pmap, kwargs)):
                return await original(**kwargs)
        asent = make(asend, True)

        @functools.wraps(original)
        async def acall(*args, **kwargs):
            kwargs = named(args, kwargs)
            return await (original if _is_part(kwargs) else asent)(**kwargs)
        setattr(acall, _MARK, True)
        return acall

    def send(pmap, **kwargs):
        with _REQUESTS.add(_Sent(pmap, kwargs)):
            return original(**kwargs)
    sent = make(send, False)

    @functools.wraps(original)
    def call(*args, **kwargs):
        kwargs = named(args, kwargs)
        return (original if _is_part(kwargs) else sent)(**kwargs)
    setattr(call, _MARK, True)
    return call


def _model(kwargs: dict) -> str:
    return str(kwargs.get("model", ""))


def _chat(provider: str, ward: Ward) -> Callable[[Callable, bool], Callable]:
    fields = (*_FIELDS[provider], *(("metadata",) if provider in _WITH_METADATA else ()))

    def handler(_provider: str, as_json: bool, pmap: Any, keep: Any) -> _Answer:
        return _Answer(pmap, as_json, keep)

    def make(send: Callable, is_async: bool) -> Callable:
        def ask(pmap: Any, **kwargs: Any) -> Any:
            if litellm.enable_preview_features and "metadata" not in fields and kwargs.get("metadata"):
                # With this setting the provider gets it, too.
                kwargs["metadata"] = redact_field("metadata", kwargs["metadata"], DEST_LLM, pmap)
            return send(pmap, **kwargs)
        return _wrap_create(ask, provider, "litellm", fields, ward, framework="litellm", is_async=is_async,
                            copies=True, with_map=True, handler=handler)
    return make


def _one_way(name: str, ward: Ward) -> Callable[[Callable, bool], Callable]:
    operation, fields, masks = _ONE_WAY[name]
    return lambda send, _is_async: _wrap_one_way(
        functools.partial(send, None), name, "litellm", fields, ward, operation, framework="litellm", masks=masks)


def _embedding(ward: Ward) -> Callable[[Callable, bool], Callable]:
    from taintward.sdk.integrations._embed import embed_async, embed_sync

    def make(send: Callable, is_async: bool) -> Callable:
        def embed(**kwargs: Any) -> Any:
            given = {**kwargs, **_extra_body(kwargs)}
            content = {k: given[k] for k in ("input", *_USER) if given.get(k) is not None}
            return (embed_async if is_async else embed_sync)(
                ward, "litellm", "litellm", _model(kwargs), content,
                lambda sent: send(None, **_with_fields(kwargs, sent)))
        return embed
    return make


def _makers(ward: Ward) -> dict[str, Callable[[Callable, bool], Callable]]:
    """Every function that is patched, and what makes its gate."""
    makers = {**{name: _chat(provider, ward) for name, provider in _FUNCTIONS.items()},
              **{name: _one_way(name, ward) for name in _ONE_WAY}, "embedding": _embedding(ward)}
    return {**makers, **{f"a{name}": make for name, make in makers.items()}}


def protect_litellm(module: Any = None, *, ward: Ward | None = None) -> Any:
    """Patch the functions of ``litellm`` in place and return the module:
    ``completion``, ``responses``, ``compact_responses``, ``text_completion``,
    ``anthropic_messages``, ``embedding``, ``rerank``, ``moderation``,
    ``image_generation``, ``image_edit`` and ``speech``, their async versions,
    ``acount_tokens``, and ``create_file`` for a batch. Calling it again does
    nothing."""
    mod = module or litellm
    w = _resolve(ward, None)
    makers = _makers(w)
    new: dict[int, tuple[Any, Any]] = {}
    # litellm.main has older functions with the same names, for its own helpers.
    for place in (mod, getattr(mod, "main", None)):
        for name in (*makers, "create_file", "acreate_file") if place is not None else ():
            fn = getattr(place, name, None)
            if fn is None or getattr(fn, _MARK, False):
                continue
            if id(fn) not in new:
                names = _names(place, name)
                new[id(fn)] = fn, (_guard(fn, names, makers[name]) if name in makers
                                   else _batch_file(fn, names, w))
            setattr(place, name, new[id(fn)][1])
    for name, other in list(sys.modules.items()) if mod is litellm else ():
        if name.startswith("litellm."):  # it is imported by name in some of them
            for attr, value in list(vars(other).items()):
                if id(value) in new:
                    setattr(other, attr, new[id(value)][1])
    return mod


def _batch_file(original: Callable, names: list[str], ward: Ward) -> Callable:
    create = _wrap_files_create(original, ward)

    @functools.wraps(original)
    def call(*args, **kwargs):
        return create(**{**dict(zip(names, args)), **kwargs})
    setattr(call, _MARK, True)
    return call


# --- proxy -------------------------------------------------------------------

# The format of the request and of the answer, by the proxy's call type.
_FORMATS = {
    "completion": "openai.chat", "acompletion": "openai.chat",
    "responses": "openai.responses", "aresponses": "openai.responses",
    "text_completion": "openai.completions", "atext_completion": "openai.completions",
    "anthropic_messages": "anthropic", "aanthropic_messages": "anthropic",
    "generate_content": "gemini", "agenerate_content": "gemini",
    "generate_content_stream": "gemini", "agenerate_content_stream": "gemini",
    "image_generation": "images", "aimage_generation": "images",
    "image_edit": "images", "aimage_edit": "images",
}
# What any other request can hold: speech, moderation, search, an endpoint of
# a later version, a provider's own API that the proxy passes through.
_ANY_FIELDS = ("system", "instructions", "systemInstruction", "system_instruction", "messages",
               "input", "contents", "prompt", "suffix", "query", "documents", "question",
               "questions", "message", "chat_history", "preamble", "inputText", "instances",
               "texts", *_USER)


def _is_rag(call_type: str) -> bool:
    return "embedding" in call_type or "vector_store" in call_type


def _own_metadata(data: dict) -> str:
    """The field that the proxy keeps for itself. The newer endpoints send
    ``metadata`` to the provider."""
    return "litellm_metadata" if "litellm_metadata" in data else "metadata"


def _wants_json(data: dict) -> bool:
    return any(_json_answer(provider, data) for provider in _FIELDS)


def _with_own_id(data: dict) -> dict:
    """The request with the id of the earlier answer as the hooks see it in
    that answer: the proxy encrypts it for the client."""
    id_ = data.get("previous_response_id")
    if not isinstance(id_, str):
        return data
    try:
        from litellm.proxy.hooks.responses_id_security import ResponsesIDSecurity
        own = ResponsesIDSecurity()._decrypt_response_id(id_)[0]
    except Exception:  # not a public function. An unknown id is no danger, see ``map_for``
        return data
    return {**data, "previous_response_id": own}


class _Answer:
    """Restores the chunks of a streamed answer. Its format shows in the
    first chunk that has one: a typed object, or the raw bytes of an event.
    ``keep``: see ``_Keeper``."""

    def __init__(self, pmap, json_content: bool, keep: _Keeper) -> None:
        self.pmap = pmap
        self.json_content = json_content
        self.keep = keep
        self.handler: Any = None
        self.raw: ServerEvents | None = None

    def item(self, chunk: Any) -> list:
        if isinstance(chunk, (bytes, str)):
            if self.raw is None:
                self.raw = ServerEvents(_Answer(self.pmap, self.json_content, self.keep))
            return self.raw.item(chunk)
        if self.handler is None:
            provider = self._format(chunk)
            if provider is None:
                return [chunk]
            self.handler = _stream_handler(provider, self.json_content, self.pmap, self.keep)
        return self.handler.item(chunk)

    @staticmethod
    def _format(chunk: Any) -> str | None:
        kind = get(chunk, "type")
        if isinstance(kind, str) and kind.startswith("response."):
            return "openai.responses"
        if isinstance(kind, str) and kind.startswith(("message_", "content_block_")):
            return "anthropic"
        if get(chunk, "candidates"):
            return "gemini"
        choices = get(chunk, "choices")
        if not choices:
            return None
        return "openai.chat" if get(choices[0], "delta") is not None else "openai.completions"

    def end(self) -> list:
        inner = self.raw or self.handler
        return inner.end() if inner is not None else []

    def view(self) -> Any:
        """The answer as the model wrote it."""
        inner = self.raw.handler if self.raw is not None else self.handler
        return inner.view() if inner is not None else []


class TaintwardGuardrail(CustomGuardrail):
    """LiteLLM proxy guardrail: placeholders to the provider, real values to
    the client. Uses the global Ward (``taintward.init``) unless one is given."""

    def __init__(self, ward: Ward | None = None, max_pending: int = 10000, **kwargs):
        self._ward = ward
        self._pending: OrderedDict[str, tuple[str, History]] = OrderedDict()
        self._lock = threading.Lock()
        self._max = max_pending
        super().__init__(**kwargs)

    @property
    def ward(self) -> Ward:
        return self._ward or _resolve(None, None)

    def _keep(self, provider: str, history: History) -> str:
        rid = uuid.uuid4().hex
        with self._lock:
            self._pending[rid] = provider, history
            while len(self._pending) > self._max:
                self._pending.popitem(last=False)
        return rid

    def _take(self, data: dict) -> tuple[str, History]:
        rid = str((data.get(_own_metadata(data)) or {}).get("taintward_request"))
        with self._lock:
            return self._pending.pop(rid) if rid in self._pending else ("", History(None))

    async def async_pre_call_hook(self, user_api_key_dict, cache, data: dict, call_type):
        ward = self.ward
        if _is_rag(call_type):
            return self._mask_rag(ward, data)
        provider = _FORMATS.get(call_type, "")
        given = {**data, **_extra_body(data)}
        fields = [k for k in _FIELDS.get(provider, _ANY_FIELDS) if given.get(k) is not None]
        if provider in ("openai.responses", "anthropic") and "litellm_metadata" in data:
            fields += [k for k in ("metadata",) if given.get(k) is not None]
        if not fields:
            return data
        # A ranking needs to tell the values apart. Other text without a
        # format gets masks: a placeholder in it would never be restored.
        numbered = provider or call_type in ("rerank", "arerank")
        asked = _with_own_id(data)
        pmap = _map_for(provider, asked, ward) if numbered else None
        with _guard_request(provider, "litellm", fields, asked, ward, pmap,
                            framework="litellm-proxy") as call:
            data.update(_with_fields(data, _send_fields(provider, call, ward) if provider else call.kwargs))
        if provider and pmap is not None and pmap.can_restore():
            own = _own_metadata(data)
            data[own] = {**(data.get(own) or {}), "taintward_request": self._keep(provider, call.history)}
        return data

    @staticmethod
    def _mask_rag(ward: Ward, data: dict) -> dict:
        from taintward.sdk.integrations._embed import embed_sync
        given = {**data, **_extra_body(data)}
        content = {k: given[k] for k in ("input", "query", *_USER) if given.get(k) is not None}
        embed_sync(ward, "litellm-proxy", "litellm", _model(data), content,
                   lambda sent: data.update(_with_fields(data, sent)))
        return data

    async def async_post_call_success_hook(self, data: dict, user_api_key_dict, response):
        provider, history = self._take(data)
        # Restored in a copy: the proxy logs its own object.
        return restore_answer(history, provider, data, response, self.ward, copies=True)

    async def async_post_call_streaming_iterator_hook(self, user_api_key_dict, response,
                                                      request_data: dict):
        """Restore a streamed answer chunk by chunk (the client gets restored
        copies; the chunks LiteLLM keeps for logging keep the placeholders)."""
        provider, history = self._take(request_data)
        pmap = history.pmap
        answer = _Answer(pmap, _wants_json(request_data), _Keeper(provider, request_data, history))
        async for chunk in response:
            for out in answer.item(chunk):
                yield out
        for out in answer.end():
            yield out
        if pmap is not None:
            hist.check_answer(pmap, answer.view(), spaced=False, json_content=answer.json_content,
                              strict=getattr(self.ward, "placeholder_strict", False))

    async def async_post_call_failure_hook(self, request_data: dict, *args, **kwargs):
        self._take(request_data)


__all__ = ["protect_litellm", "TaintwardGuardrail"]
