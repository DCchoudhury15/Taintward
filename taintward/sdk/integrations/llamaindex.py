"""LlamaIndex adapter.

``wrap_tools(tools, mapping)`` returns protected copies of LlamaIndex tools
(``FunctionTool``, ``QueryEngineTool`` or any ``AsyncBaseTool``). ``call`` /
``acall`` (what agents use) run through the destination gate for the tool's
name. A workflow ``Context`` argument is passed through untouched. The
returned ``ToolOutput`` is recorded masked on the span.

``protect_llm(llm)`` returns a protected copy of a LlamaIndex LLM. ``chat``,
``achat``, ``complete`` and ``acomplete`` and their ``stream_*`` versions
send the request redacted for the ``llm`` destination: the text in all blocks
of a message (text, thinking, tool calls, citations, titles, text files) and
``additional_kwargs`` (where OpenAI style tool calls live). Only ids, names,
file addresses and what the provider signed (``_READER``) are left as they
are. Text in the settings of the LLM (``additional_kwargs``, ``user``, ..., see
``_settings.py``) is redacted too, also for an embedding model.
``chat_with_tools`` and agents go through these methods too. For a
structured answer (``structured_predict`` and its versions, also behind
``as_structured_llm``) LlamaIndex makes the messages from a prompt, and some LLM
classes then send them without any of those methods: there the prompt itself
hands out redacted messages (``_Prompt``), and the object that comes back is
restored. With placeholders on, the answer is restored: the text and tool call blocks and
``additional_kwargs``. A stream hands out restored copies of
its chunks: each chunk's message (the text so far) is restored, and the
``delta`` strings are restored piece by piece, so a placeholder split across
two deltas is restored whole (text held back for that comes in one extra
chunk at the end).

``response.raw`` (the provider's own response) is left as the provider sent
it, with placeholders.

Embeddings and ingestion (destination ``rag``, masks, see ``_embed.py``):
``protect_embedding(embed_model)`` returns a protected copy of an embedding
model; the text of documents and queries is masked before it is sent.
``redact_nodes()`` is a transformation for an ``IngestionPipeline`` (or
``VectorStoreIndex.from_documents(..., transformations=[...])``): it masks
the text and metadata of each node, so what the vector store and docstore
keep is masked too. Put it after the splitter and before the embedding
model.
"""

from __future__ import annotations

import contextlib
import functools
from typing import Any, Callable, Iterable, Mapping

from llama_index.core.base.llms.types import (
    ChatMessage,
    ChatResponse,
    CompletionResponse,
    TextBlock,
    ThinkingBlock,
    ToolCallBlock,
)
from llama_index.core.prompts import BasePromptTemplate
from llama_index.core.tools.types import BaseTool
from pydantic import PrivateAttr

from taintward.sdk import placeholders as ph
from taintward.sdk.destinations import DEST_LLM
from taintward.sdk.integrations import Ward, _resolve
from taintward.sdk.integrations import _history as hist
from taintward.sdk.integrations._common import (
    Requests,
    finish_llm,
    is_protected,
    isolated_aiter,
    isolated_iter,
    llm_call,
    protected_copy,
    tool_call,
    ward_of,
)
from taintward.sdk.integrations._parts import Reader
from taintward.sdk.integrations._payload import OPAQUE_KEYS, redact_structure, to_plain
from taintward.sdk.integrations._settings import Settings
from taintward.sdk.integrations._stream import Pieces, clone
from taintward.sdk.redact import redact_payload

FRAMEWORK = "llamaindex"

# LLM classes often call one method from another (CustomLLM.chat calls complete).
_REQUESTS = Requests("taintward_llamaindex")


# ---------------------------------------------------------------------------
# tools
# ---------------------------------------------------------------------------

def _split(tool, kwargs: dict) -> tuple[dict, dict]:
    ctx = getattr(tool, "ctx_param_name", None)
    keep = {k: v for k, v in kwargs.items() if k == ctx}
    return {k: v for k, v in kwargs.items() if k != ctx}, keep


def _out_view(out: Any) -> Any:
    content = getattr(out, "content", None)
    return content if isinstance(content, str) else str(out)


def _tool_class(base: type) -> type:
    class Protected(base):  # type: ignore[misc, valid-type]
        def call(self, *args, **kwargs):
            data, keep = _split(self, kwargs)
            with tool_call(ward_of(self), self.metadata.name, FRAMEWORK,
                           args=args, kwargs=data) as call:
                out = super().call(*call.args, **call.kwargs, **keep)
                call.record_result(out, view=_out_view(out))
            return out

        async def acall(self, *args, **kwargs):
            data, keep = _split(self, kwargs)
            with tool_call(ward_of(self), self.metadata.name, FRAMEWORK,
                           args=args, kwargs=data) as call:
                out = await super().acall(*call.args, **call.kwargs, **keep)
                call.record_result(out, view=_out_view(out))
            return out

    return Protected


def wrap_tool(tool: BaseTool, mapping: Mapping[str, Any] | None = None, *,
              ward: Ward | None = None) -> BaseTool:
    if is_protected(tool):
        return tool
    return protected_copy(tool, _tool_class, _resolve(ward, mapping))


def wrap_tools(tools: Iterable[BaseTool], mapping: Mapping[str, Any] | None = None, *,
               ward: Ward | None = None) -> list[BaseTool]:
    w = _resolve(ward, mapping)
    return [wrap_tool(t, ward=w) for t in tools]


# ---------------------------------------------------------------------------
# messages
# ---------------------------------------------------------------------------

# What is not user data in a block: ids and names, files and their addresses,
# and what the provider signed (``additional_information``).
_READER = Reader(own=("llama_index.",), mime="document_mimetype", base64=True, keep=frozenset({
    "block_type", "tool_call_id", "tool_name", "url", "path", "data", "image", "audio", "video",
    "document_mimetype", "image_mimetype", "video_mimetype", "format", "detail", "fps",
    "num_tokens", "additional_information", "additional_location_info", "cache_control",
}))


_ANSWER_ROLES = hist.ANSWER_ROLES | {"chatbot"}


def _role(m: ChatMessage) -> str:
    return str(getattr(m.role, "value", m.role))


def _block_data(b: Any) -> dict:
    """A block of an answer as plain data (see ``_history``)."""
    if isinstance(b, ThinkingBlock):
        return {"type": "thinking", "thinking": b.content, "id": b.additional_information.get("id"),
                "signature": b.additional_information.get("signature")}
    if isinstance(b, TextBlock):
        return {"type": "text", "text": b.text}
    if isinstance(b, ToolCallBlock):
        return {"type": "call", ("arguments" if isinstance(b.tool_kwargs, str) else "args"): b.tool_kwargs}
    return {"type": b.block_type, "content": _READER.values(b)}


def _put(b: Any, fields: Mapping[str, Any]) -> Any:
    """The block with these fields of ``_block_data``."""
    for name, field in (("thinking", "content"), ("text", "text"),
                        ("arguments", "tool_kwargs"), ("args", "tool_kwargs")):
        if name in fields:
            return b.model_copy(update={field: fields[name]})
    values = iter(fields.get("content", ()))
    return _READER.map(b, lambda _name, value: next(values, value))


def _plain(value: Any) -> Any:
    value = to_plain(value)
    if isinstance(value, Mapping):
        return {k: _plain(v) for k, v in value.items() if k not in OPAQUE_KEYS}
    return [_plain(v) for v in value] if isinstance(value, (list, tuple)) else value


def _extra(m: ChatMessage) -> Any:
    return _plain({k: v for k, v in m.additional_kwargs.items() if k != "raw"})


def _dump(m: Any) -> Any:
    """The data of a message, for the span and the checks. The dump of the
    framework fails on bytes that are no text (a signature of Gemini)."""
    if not isinstance(m, ChatMessage):  # a prompt
        return m
    return {"role": _role(m), "content": [v for b in m.blocks for v in _READER.values(b)],
            "additional_kwargs": _extra(m)}


def _turn(m: Any, destination: str) -> hist.Turn:
    if not isinstance(m, ChatMessage):
        return hist.message_turn(m, destination)

    def redact(placeholders: Any, own: hist.Own) -> ChatMessage:
        def read(name: str, value: Any) -> Any:
            # Tool call arguments have no protocol fields: every key is data.
            if name == "tool_kwargs":
                return redact_payload(value, destination, placeholders=placeholders)
            return redact_structure(value, destination, placeholders)

        return m.model_copy(update={
            "blocks": [_put(b, own[i]) if i in own else _READER.map(b, read) for i, b in enumerate(m.blocks)],
            "additional_kwargs": redact_structure(dict(m.additional_kwargs), destination, placeholders)})

    if _role(m) not in _ANSWER_ROLES:
        return hist.Turn(_dump(m), redact, view=_dump, results=_role(m) in ("tool", "function"))
    return hist.Turn(_extra(m), redact, [_block_data(b) for b in m.blocks], answer=True, view=_dump)


def _restore_message(m: ChatMessage, pmap, *, whole: bool = True) -> ChatMessage:
    """A restored copy. ``whole=False``: a message that is still streamed."""
    def read(name: str, value: Any) -> Any:
        if not isinstance(value, str):
            return pmap.restore(value)
        if name == "tool_kwargs":
            return pmap.restore_json(value) if whole else pmap.restore_json_fragment(value)
        return pmap.restore_text(value, spaced=whole)

    return m.model_copy(update={
        "blocks": [b.model_copy(update={"content": pmap.restore_exact(b.content)})
                   if isinstance(b, ThinkingBlock) and b.content else _READER.map(b, read) for b in m.blocks],
        "additional_kwargs": _restore_extra(m.additional_kwargs, pmap)})


def _restore_extra(kwargs: Mapping[str, Any], pmap) -> dict:
    # In a copy: a stream goes on to collect tool calls in these objects.
    return pmap.restore_inplace({k: v if k == "raw" else clone(v) for k, v in kwargs.items()})


def _restore_response(resp: Any, pmap) -> Any:
    if isinstance(resp, ChatResponse):
        resp.message = _restore_message(resp.message, pmap)
        resp.additional_kwargs = _restore_extra(resp.additional_kwargs, pmap)
    elif isinstance(resp, CompletionResponse):
        resp.text = pmap.restore_text(resp.text)
        resp.additional_kwargs = _restore_extra(resp.additional_kwargs, pmap)
    else:  # an object, see _Prediction
        resp = pmap.restore_inplace(clone(resp))
    return resp


class _Chunks:
    """Restored copies of streamed responses (the stream's own chunks keep
    the placeholders). The full text of each chunk is restored as a whole;
    ``delta`` goes through a ``StreamRestorer``."""

    def __init__(self, pmap) -> None:
        self.p = Pieces(pmap)
        self.pmap = self.p.pmap
        self.last: Any = None

    def chunk(self, resp: Any) -> Any:
        if self.pmap is None:
            self.last = resp
            return resp
        if not isinstance(resp, (ChatResponse, CompletionResponse)):
            self.last = _restore_response(resp, self.pmap)
            return self.last
        new = resp.model_copy()
        if isinstance(resp, ChatResponse):
            new.message = _restore_message(resp.message, self.pmap, whole=False)
            self._thinking("message", resp.message.additional_kwargs, new.message.additional_kwargs)
        else:
            new.text = self.pmap.restore_text(resp.text, spaced=False)
        new.additional_kwargs = _restore_extra(resp.additional_kwargs, self.pmap)
        self._thinking("response", resp.additional_kwargs, new.additional_kwargs)
        if isinstance(resp.delta, str):
            new.delta = self.p.push("delta", resp.delta)
        self.last = new
        return new

    def _thinking(self, place: str, was: Mapping[str, Any], new: dict) -> None:
        """``thinking_delta`` comes in pieces, too."""
        piece = was.get("thinking_delta")
        if isinstance(piece, str):
            new["thinking_delta"] = self.p.push(place, piece, "exact") if piece else self.p.flush(place)

    def end(self) -> Any:
        """One extra chunk with the held end of the deltas, or None."""
        held = {key: self.p.flush(key) for key in ("delta", "message", "response")}
        if not any(held.values()):
            return None

        def rest(kwargs: Mapping[str, Any], place: str) -> dict:
            return {k: held[place] if k == "thinking_delta" else v for k, v in kwargs.items()}

        extra = self.last.model_copy()
        extra.delta = held["delta"]
        extra.additional_kwargs = rest(extra.additional_kwargs, "response")
        if isinstance(extra, ChatResponse):
            extra.message = extra.message.model_copy(update={
                "additional_kwargs": rest(extra.message.additional_kwargs, "message")})
        return extra


def _view(resp: Any) -> Any:
    if isinstance(resp, ChatResponse):
        return [_dump(resp.message)]
    return resp.text if isinstance(resp, CompletionResponse) else to_plain(resp)


def _answer(resp: Any) -> list[dict]:
    return [_block_data(b) for b in resp.message.blocks] if isinstance(resp, ChatResponse) else []


def _model(llm) -> str:
    meta = getattr(llm, "metadata", None)
    return str(getattr(meta, "model_name", "") or getattr(llm, "model", ""))


def _history(settings: Settings, messages: Iterable[Any] = ()) -> hist.History:
    llm = settings.llm
    return hist.history_for(ward_of(llm), _model(llm), to=FRAMEWORK, settings=settings.fields(), parts=[
        _block_data(b) for m in messages if isinstance(m, ChatMessage) for b in m.blocks])


class _Request:
    """Redacts one request and restores what comes back. ``value``: its
    messages, or a prompt. ``rest``: the other arguments without a name."""

    def __init__(self, settings: Settings, field: str, value: Any, rest: tuple = (),
                 history: hist.History | None = None):
        self.settings, self.value, self.rest = settings, value, rest
        self.ward = ward_of(settings.llm)
        messages = [value] if field == "prompt" else value
        self.history = history or _history(settings, messages)
        self.pmap = self.history.pmap
        self._request = hist.Request({**settings.texts, "messages": [_turn(m, DEST_LLM) for m in messages]},
                                     self.history)
        self.call = llm_call(
            self.ward, _model(settings.llm), FRAMEWORK, "llamaindex",
            {**settings.texts, "messages": [_dump(m) for m in messages]}, self.pmap,
            redact=self._request.redact, view=self._shown)

    def _shown(self, sent: dict) -> dict:
        shown = self._request.view(sent)
        return {**shown, "messages": [_dump(m) for m in shown["messages"]]}

    def __enter__(self):
        self.call.__enter__()
        self.settings.apply(self.call.kwargs)
        if self._request.talk is not None:
            messages = self._request.talk["messages"]
            self.value = messages[0] if isinstance(self.value, str) else messages
        found = self.history.line(self.ward)
        if found:
            self.call.span.set_attribute("taintward.placeholders.instruction", True)
            line, place = found
            if isinstance(self.value, str):
                self.value = f"{line}\n\n{self.value}"
            elif place is None:
                self.value.insert(0, ChatMessage(role="system", content=line))
            else:
                self.value.insert(place + 1, ChatMessage(role="user", content=ph.note_for(line)))
        return self

    def __exit__(self, *exc):
        return self.call.__exit__(*exc)

    @property
    def llm(self) -> Any:
        return self.settings.llm

    @property
    def args(self) -> tuple:
        return (self.value, *self.rest)

    @property
    def kwargs(self) -> dict:
        return self.settings.kwargs

    def _remember(self, wrote: list[dict], gave: Any) -> None:
        self.history.remember(wrote, _answer(gave))
        self.history.answered(hist.response_id(getattr(gave, "raw", None)), wrote)

    def done(self, resp: Any) -> Any:
        wrote = _answer(resp)  # restoring changes the answer in place
        if finish_llm(self.call, self.ward, self.pmap, _view(resp)):
            resp = _restore_response(resp, self.pmap)
        self._remember(wrote, resp)
        return resp

    def finish_stream(self, last: Any, gave: Any) -> None:
        """Record the streamed answer (placeholder version) and check it.
        ``last``: the last chunk of the stream, ``gave``: what became of it."""
        if last is not None:
            self._remember(_answer(last), gave)
            finish_llm(self.call, self.ward, self.pmap, _view(last), spaced=False)


class _Prompt(BasePromptTemplate):
    """The application's prompt for a structured answer. LlamaIndex fills it in
    on the way to the provider. ``redact`` changes what it gets then."""

    _prompt: Any = PrivateAttr()
    _args: dict = PrivateAttr()
    _redact: Callable[[str, Any], Any] = PrivateAttr()

    def __init__(self, prompt: Any, args: dict, redact: Callable[[str, Any], Any]):
        super().__init__(metadata=prompt.metadata, template_vars=prompt.template_vars, kwargs=prompt.kwargs,
                         output_parser=None)
        self._prompt, self._args, self._redact = prompt, args, redact

    def format(self, llm: Any = None, **kwargs: Any) -> str:
        text = self._prompt.format(llm=llm, **{**self._args, **kwargs})
        return self._redact("prompt", self.output_parser.format(text) if self.output_parser else text)

    def format_messages(self, llm: Any = None, **kwargs: Any) -> list[ChatMessage]:
        messages = self._prompt.format_messages(llm=llm, **{**self._args, **kwargs})
        return self._redact("messages", self.output_parser.format_messages(messages) if self.output_parser
                            else messages)

    def partial_format(self, **kwargs: Any) -> _Prompt:
        return _Prompt(self._prompt, {**self._args, **kwargs}, self._redact)

    def get_template(self, llm: Any = None) -> str:
        return self._prompt.get_template(llm)


class _Prediction:
    """A structured answer: a request that starts when LlamaIndex makes the
    messages from the prompt."""

    def __init__(self, llm, output_cls: Any, prompt: Any, llm_kwargs: Any = None, **prompt_args: Any):
        self._settings = Settings(llm, llm_kwargs or {})
        self._history: hist.History | None = _history(self._settings)
        self._open = contextlib.ExitStack()
        self._request: _Request | None = None
        self.args = (output_cls, _Prompt(prompt, prompt_args, self._redact))
        self.kwargs = {"llm_kwargs": self._settings.kwargs}

    def _redact(self, field: str, value: Any) -> Any:
        request = _Request(self._settings, field, value, history=self._history)
        self._history = None  # of this request
        self._request = self._open.enter_context(request)
        return request.value

    def __enter__(self):
        self._settings.prepare(self._history.pmap)
        return self

    @property
    def llm(self) -> Any:
        return self._settings.llm

    def __exit__(self, *exc):
        return self._open.__exit__(*exc)

    @property
    def pmap(self) -> Any:
        started = self._request or self._history
        return started.pmap if started is not None else None

    def done(self, answer: Any) -> Any:
        return self._request.done(answer) if self._request is not None else answer

    def finish_stream(self, last: Any, gave: Any) -> None:
        if self._request is not None:
            self._request.finish_stream(last, gave)


def _request(field: str) -> Callable[..., _Request | None]:
    """The messages or the prompt of a call, given by position or by name.
    LlamaIndex's own helpers (``chat_with_tools`` and the agents on top of
    it) call ``llm.astream_chat(messages=...)``, by name."""
    def make(llm: Any, *args: Any, **kwargs: Any) -> _Request | None:
        if not args and field not in kwargs:
            raise TypeError(f"missing required argument: {field!r}")
        value, *rest = args or [kwargs.pop(field)]
        if _REQUESTS.has(llm, value if field == "prompt" else [_dump(m) for m in value]):
            return None
        return _Request(Settings(llm, kwargs), field, value, tuple(rest))
    return make


def _prediction(llm: Any, output_cls: Any, prompt: Any, *args: Any, **kwargs: Any) -> _Prediction | None:
    return None if isinstance(prompt, _Prompt) else _Prediction(llm, output_cls, prompt, *args, **kwargs)


def _llm_class(base: type) -> type:
    """``scope``: makes the gate for one call from its arguments. None: the
    call is a part of a request that has one."""
    def plain(original: Callable, scope: Callable) -> Callable:
        @functools.wraps(original)
        def method(self, *args, **kwargs):
            request = scope(self, *args, **kwargs)
            if request is None:
                return original(self, *args, **kwargs)
            with request as req, _REQUESTS.add(req):
                return req.done(original(req.llm, *req.args, **req.kwargs))
        return method

    def aplain(original: Callable, scope: Callable) -> Callable:
        @functools.wraps(original)
        async def method(self, *args, **kwargs):
            request = scope(self, *args, **kwargs)
            if request is None:
                return await original(self, *args, **kwargs)
            with request as req, _REQUESTS.add(req):
                return req.done(await original(req.llm, *req.args, **req.kwargs))
        return method

    # A stream runs in a context of its own, so what is set there stays there.
    def stream(original: Callable, scope: Callable) -> Callable:
        @functools.wraps(original)
        def method(self, *args, **kwargs):
            request = scope(self, *args, **kwargs)
            if request is None:
                return original(self, *args, **kwargs)

            def gen():
                with request as req, _REQUESTS.add(req):
                    last = chunks = None
                    for last in original(req.llm, *req.args, **req.kwargs):
                        chunks = chunks or _Chunks(req.pmap)
                        yield chunks.chunk(last)
                    if chunks is not None:
                        extra = chunks.end()
                        if extra is not None:
                            yield extra
                        req.finish_stream(last, chunks.last)
            return isolated_iter(gen())
        return method

    def astream(original: Callable, scope: Callable) -> Callable:
        @functools.wraps(original)
        async def method(self, *args, **kwargs):
            request = scope(self, *args, **kwargs)
            if request is None:
                return await original(self, *args, **kwargs)

            async def gen():
                with request as req, _REQUESTS.add(req):
                    last = chunks = None
                    async for last in await original(req.llm, *req.args, **req.kwargs):
                        chunks = chunks or _Chunks(req.pmap)
                        yield chunks.chunk(last)
                    if chunks is not None:
                        extra = chunks.end()
                        if extra is not None:
                            yield extra
                        req.finish_stream(last, chunks.last)
            return isolated_aiter(gen())
        return method

    ns = {}
    for name, scope in (("chat", _request("messages")), ("complete", _request("prompt")),
                        ("structured_predict", _prediction),
                        ("structured_predict_without_function_calling", _prediction)):  # Gemini
        for full, wrap in ((name, plain), ("a" + name, aplain), ("stream_" + name, stream),
                           ("astream_" + name, astream)):
            if hasattr(base, full):
                ns[full] = wrap(getattr(base, full), scope)
    return type("Protected", (base,), ns)


def protect_llm(llm: Any, *, ward: Ward | None = None) -> Any:
    if is_protected(llm):
        return llm
    return protected_copy(llm, _llm_class, _resolve(ward, None))


# ---------------------------------------------------------------------------
# embeddings and ingestion (destination rag)
# ---------------------------------------------------------------------------


def _embedding_class(base: type) -> type:
    from taintward.sdk.integrations._embed import protected_class
    return protected_class(base, FRAMEWORK, lambda model: str(
        getattr(model, "model_name", "") or type(model).__name__), (
        "get_query_embedding", "aget_query_embedding", "get_text_embedding", "aget_text_embedding",
        "get_text_embedding_batch", "aget_text_embedding_batch"))


def protect_embedding(embed_model: Any, *, ward: Ward | None = None) -> Any:
    """Return a protected copy of a LlamaIndex embedding model: document and
    query text is masked for the ``rag`` destination before it is sent, and
    an ``embeddings <model>`` span is recorded."""
    if is_protected(embed_model):
        return embed_model
    return protected_copy(embed_model, _embedding_class, _resolve(ward, None))


def _redact_class():
    from llama_index.core.schema import TransformComponent
    from pydantic import PrivateAttr

    from taintward.sdk.integrations._embed import store_sync

    class TaintwardRedactNodes(TransformComponent):
        """Masks the text and metadata of each node for the ``rag``
        destination (returns masked copies; the input nodes are not
        changed)."""

        _ward: Any = PrivateAttr(default=None)

        def __call__(self, nodes, **kwargs):
            nodes = list(nodes)
            content = {"nodes": [{"text": n.get_content(), "metadata": dict(n.metadata)}
                                 for n in nodes]}

            def send(masked: dict) -> list:
                out = []
                for node, m in zip(nodes, masked["nodes"]):
                    new = node.model_copy(deep=True)
                    new.set_content(m["text"])
                    new.metadata = m["metadata"]
                    out.append(new)
                return out
            return store_sync(self._ward or _resolve(None, None), FRAMEWORK, "ingestion",
                              content, send)
    return TaintwardRedactNodes


_REDACT_CLS: type | None = None


def redact_nodes(*, ward: Ward | None = None) -> Any:
    """A transformation that masks node text and metadata for the ``rag``
    destination (``IngestionPipeline(transformations=[splitter,
    redact_nodes(), embed_model])``)."""
    global _REDACT_CLS
    if _REDACT_CLS is None:
        _REDACT_CLS = _redact_class()
    t = _REDACT_CLS()
    t._ward = ward
    return t


__all__ = ["wrap_tool", "wrap_tools", "protect_llm", "protect_embedding", "redact_nodes"]
