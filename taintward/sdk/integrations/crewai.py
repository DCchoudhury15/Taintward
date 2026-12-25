"""CrewAI adapter.

``wrap_tools(tools, mapping)`` returns protected copies of CrewAI tools
(``BaseTool`` subclasses and ``@tool`` functions). The gate is in ``_run`` /
``_arun``, which every tool use ends in (also through ``to_structured_tool``
and, for native tool calls, ``run``), so name, description, args schema,
caching, usage limits and ``result_as_answer`` are unchanged. Each run goes
through the destination gate for the tool's name.

``protect_llm(llm)`` returns a protected copy of a CrewAI LLM (``crewai.LLM``
or any ``BaseLLM``). ``call`` / ``acall`` send the messages redacted for the
``llm`` destination and restore placeholders in the answer before CrewAI
parses it, so a tool call written by the model, as text or as a native tool
call, reaches the tool with real values. When CrewAI runs a function inside
``call``, the function gets the real values, and what it returns can go to the
model, so it is redacted too. Of the files given to a crew, the text files are
read; any other file, and one behind an address, is passed on. Text in the
settings of the LLM (``user``, ``metadata``, ``additional_params``, ..., see
``_settings.py``) is redacted too. The chunks of a crew with ``stream=True``
have the placeholders in them, the result of the crew the real values.

CrewAI sends text to the provider in two more ways. Before a request it asks
how many tokens the messages have (``get_input_tokens_count``): that request is
redacted the same way. For a task with ``output_json`` it makes a client of its
own from the settings of the LLM (``InternalInstructor``), which would go around
the protected copy: with a protected LLM, the LLM itself is asked.

Use both::

    agent = Agent(role=..., goal=..., backstory=...,
                  llm=tw.protect_crewai_llm(LLM(model="gpt-4.1")),
                  tools=tw.wrap_crewai_tools([lookup, send_email]))
"""

from __future__ import annotations

import base64
import contextlib
import functools
import inspect
from typing import Any, Callable, Iterable, Iterator, Mapping

from crewai.llms.base_llm import BaseLLM
from crewai.tools import BaseTool
from crewai.tools.base_tool import Tool

from taintward.sdk import placeholders as ph
from taintward.sdk.destinations import DEST_LLM
from taintward.sdk.integrations import Ward, _resolve
from taintward.sdk.integrations import _history as hist
from taintward.sdk.integrations._common import (
    Requests,
    finish_llm,
    is_protected,
    protected_copy,
    tool_call,
    ward_of,
)
from taintward.sdk.integrations._parts import is_text_file
from taintward.sdk.integrations._payload import plain_view, to_plain
from taintward.sdk.integrations._settings import Settings, variant
from taintward.sdk.integrations._stream import clone
from taintward.sdk.integrations.llm_clients import _guard_request, _send_fields
from taintward.sdk.redact import redact_payload

FRAMEWORK = "crewai"
# CrewAI calls ``call`` once more when a model does not know ``stop``.
_REQUESTS = Requests("taintward_crewai")


def _tool_class(base: type) -> type:
    class Protected(base):  # type: ignore[misc, valid-type]
        def _run(self, *args, **kwargs):
            if inspect.iscoroutinefunction(getattr(self, "func", super()._run)):
                return self._run_async_function(*args, **kwargs)
            with tool_call(ward_of(self), self.name, FRAMEWORK, args=args, kwargs=kwargs) as call:
                out = super()._run(*call.args, **call.kwargs)
                call.record_result(out, view=plain_view(out))
            return out

        async def _run_async_function(self, *args, **kwargs):
            """CrewAI awaits what ``_run`` of an async function returns."""
            with tool_call(ward_of(self), self.name, FRAMEWORK, args=args, kwargs=kwargs) as call:
                out = await super()._run(*call.args, **call.kwargs)
                call.record_result(out, view=plain_view(out))
            return out

        async def _arun(self, *args, **kwargs):
            with tool_call(ward_of(self), self.name, FRAMEWORK, args=args, kwargs=kwargs) as call:
                out = await super()._arun(*call.args, **call.kwargs)
                call.record_result(out, view=plain_view(out))
            return out

    if issubclass(base, Tool):
        def run(self, *args, **kwargs):
            # The same as ``Tool.run``, which calls the function itself: that
            # would go around ``_run``.
            return BaseTool.run(self, *args, **kwargs)
        Protected.run = run  # type: ignore[attr-defined]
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


class _Files:
    """The file objects in the messages of one request. The request code reads
    dicts: it gets the content of the text files and the type of the others,
    and what it returns is put into copies of the objects."""

    def __init__(self) -> None:
        self._files: list[tuple[Mapping, list[dict]]] = []

    def open(self, message: Any) -> Any:
        files = message.get("files") if isinstance(message, Mapping) else None
        if not isinstance(files, Mapping) or not files:
            return message
        items = [self._item(key, file) for key, file in files.items()]
        self._files.append((files, items))
        return {**message, "files": [dict(x) for x in items]}

    @staticmethod
    def _item(key: str, file: Any) -> dict:
        item = {"key": key, "mime_type": str(getattr(file, "content_type", None) or "")}
        if is_text_file(item["mime_type"]) and not hasattr(getattr(file, "source", None), "url"):
            item["title"] = file.filename or ""
            item["data"] = base64.b64encode(file.read()).decode("ascii")
        return item

    def close(self, messages: list) -> list:
        """``messages`` (the ones from ``open``, in the same order) with file
        objects again."""
        opened = iter(self._files)
        return [{**m, "files": self._objects(*next(opened), m["files"])}
                if isinstance(m, Mapping) and isinstance(m.get("files"), list) else m
                for m in messages]

    @staticmethod
    def _objects(files: Mapping, items: list[dict], read: list[dict]) -> dict:
        out: dict = {}
        for file, before, item in zip(files.values(), items, read):
            if {**item, "key": before["key"]} != before:
                from crewai_files import FileBytes
                file = file.model_copy(update={"source": FileBytes(
                    data=base64.b64decode(item["data"]), filename=item["title"] or None)})
            key = item["key"]
            while key in out:  # two names with the same mask
                key += "_"
            out[key] = file
        return out


class _SignedCalls:
    """Gemini's own function call objects in the messages of one request. They
    are signed, and Gemini refuses a call without its signature, so CrewAI
    sends the objects back. The request code gets their arguments, and what it
    returns is put into copies of the objects."""

    FIELD, OPENED = "raw_tool_call_parts", "signed_calls"

    def __init__(self) -> None:
        self._parts: list[list] = []

    def open(self, message: Any) -> Any:
        parts = message.get(self.FIELD) if isinstance(message, Mapping) else None
        if not parts or not all(getattr(p, "function_call", None) for p in parts):
            return message
        self._parts.append(parts)
        return {**{k: v for k, v in message.items() if k != self.FIELD},
                self.OPENED: [{"arguments": p.function_call.args, "text": p.text} for p in parts]}

    def close(self, messages: list) -> list:
        """``messages`` (the ones from ``open``, in the same order) with the
        objects again."""
        opened = iter(self._parts)
        return [{**{k: v for k, v in m.items() if k != self.OPENED},
                 self.FIELD: [self._part(p, read) for p, read in zip(next(opened), m[self.OPENED])]}
                if isinstance(m, Mapping) and self.OPENED in m else m for m in messages]

    @staticmethod
    def _part(part: Any, read: dict) -> Any:
        call = part.function_call.model_copy(update={"args": read.get("arguments")})
        return part.model_copy(update={"function_call": call, "text": read.get("text")})


def _guarded(fn: Callable, pmap: Any) -> Callable:
    """A function that CrewAI runs inside ``call``."""
    @functools.wraps(fn)
    def run(*args, **kwargs):
        if pmap is not None:
            args, kwargs = pmap.restore(args), pmap.restore(kwargs)
        return redact_payload(fn(*args, **kwargs), DEST_LLM, placeholders=pmap)
    return run


def _guard_functions(args: tuple, kwargs: dict, pmap: Any) -> tuple[tuple, dict]:
    """The arguments of ``call`` behind the messages. The third one, or the one
    with the name ``available_functions``, holds functions."""
    def guard(functions: Any) -> Any:
        return {k: _guarded(fn, pmap) for k, fn in functions.items()} if functions else functions

    if len(args) > 2:
        args = (*args[:2], guard(args[2]), *args[3:])
    elif "available_functions" in kwargs:
        kwargs = {**kwargs, "available_functions": guard(kwargs["available_functions"])}
    return args, kwargs


class _Request:
    """The gate for one request. ``llm`` and ``messages`` are what to use,
    ``out`` is the answer. ``counts``: its tokens are only counted."""

    def __init__(self, llm: BaseLLM, messages: Any, *, counts: bool = False) -> None:
        self.llm, self.messages, self.out = llm, messages, None
        self._counts = counts
        self._ward = ward_of(llm)
        # Azure has an object of its own for the Responses API.
        self._sender = getattr(llm, "_responses_delegate", None) or llm
        self._settings = Settings(self._sender, {})
        self._before, self._thought = self._last(), self._thoughts()
        fields = self._settings.fields()
        if self._before[0] is not None:
            fields.setdefault("previous_response_id", self._before[0])
        self._history = hist.history_for(self._ward, getattr(llm, "model", ""), to=FRAMEWORK, settings=fields,
                                         parts=[*self._before[1], *self._thought], counts=counts)
        self.pmap = self._history.pmap

    def _last(self) -> tuple[Any, list]:
        """What the next request can go on from: the id of the last answer
        (``auto_chain``), its reasoning (``auto_chain_reasoning``)."""
        llm = self._sender
        return (getattr(llm, "_last_response_id", None) if getattr(llm, "auto_chain", False) else None,
                getattr(llm, "_last_reasoning_items", None) or []
                if getattr(llm, "auto_chain_reasoning", False) else [])

    def _thoughts(self) -> list[dict]:
        """The last thinking blocks of Claude. CrewAI keeps them, and puts them
        into the next request itself."""
        return [to_plain(b) for b in getattr(self._sender, "_previous_thinking_blocks", None) or []]

    @contextlib.contextmanager
    def open(self) -> Iterator[_Request]:
        prompt = isinstance(self.messages, str)
        files, calls = _Files(), _SignedCalls()
        texts = self._settings.texts
        request = {"model": str(getattr(self.llm, "model", "")), **texts,
                   "messages": [{"role": "user", "content": self.messages}] if prompt
                   else [calls.open(files.open(m)) for m in self.messages]}
        with self._active(), _guard_request(
                "openai.chat", FRAMEWORK, (*texts, "messages"), request, self._ward, framework=FRAMEWORK,
                counts=self._counts, history=self._history) as call:
            fields = call.kwargs if self._counts else _send_fields("openai.chat", call, self._ward)
            sent = files.close(calls.close(fields["messages"]))
            self.messages = sent[0]["content"] if prompt and len(sent) == 1 else sent
            self._settings.apply(call.kwargs)
            self._use(self._settings.llm)
            with _REQUESTS.add(self):
                yield self
            if not self._counts:
                self._finish(call)

    @contextlib.contextmanager
    def _active(self) -> Iterator[None]:
        """Functions that run inside ``call`` use the same map."""
        if self.pmap is None or ph.current() is self.pmap:
            yield
            return
        token = ph.activate(self.pmap)
        try:
            yield
        finally:
            ph.deactivate(token, clear=False)

    def _use(self, sender: BaseLLM) -> None:
        if sender is self._sender:
            return
        # A stream of one call is asked for with the application's object.
        stream = {"stream": self.llm._effective_stream()} if hasattr(self.llm, "_effective_stream") else {}
        self.llm = variant(sender, **stream) if self._sender is self.llm else variant(
            self.llm, _responses_delegate=sender, **stream)

    def _finish(self, call: Any) -> None:
        # A text, a list of native tool calls, or a structured answer.
        out = self.out
        view = [to_plain(x) for x in out] if isinstance(out, list) else to_plain(out)
        if finish_llm(call, self._ward, self.pmap, view) and self.pmap is not None:
            # In a copy: CrewAI shows its own object in its events.
            self.out = self.pmap.restore_inplace(clone(out))
        last, thoughts = self._last(), self._thoughts()
        if thoughts != self._thought:
            self._history.remember(thoughts, thoughts)
        if last != self._before:
            self._history.answered(*last)


def _llm_class(base: type) -> type:
    class Protected(base):  # type: ignore[misc, valid-type]
        def call(self, messages, *args, **kwargs):
            if _REQUESTS.has(self, messages):
                return super().call(messages, *args, **kwargs)
            with _Request(self, messages).open() as req:
                args, kwargs = _guard_functions(args, kwargs, req.pmap)
                req.out = super(Protected, req.llm).call(req.messages, *args, **kwargs)
            return req.out

        async def acall(self, messages, *args, **kwargs):
            if _REQUESTS.has(self, messages):
                return await super().acall(messages, *args, **kwargs)
            with _Request(self, messages).open() as req:
                args, kwargs = _guard_functions(args, kwargs, req.pmap)
                req.out = await super(Protected, req.llm).acall(req.messages, *args, **kwargs)
            return req.out

        def get_input_tokens_count(self, messages, *args, **kwargs):
            if _REQUESTS.has(self, messages):
                return super().get_input_tokens_count(messages, *args, **kwargs)
            with _Request(self, messages, counts=True).open() as req:
                return super(Protected, req.llm).get_input_tokens_count(req.messages, *args, **kwargs)

    return Protected


_MARK = "__taintward_patched__"


def _guard_instructor() -> None:
    """Ask a protected LLM itself where CrewAI makes a client of its own from
    the settings of the LLM."""
    from crewai.utilities.internal_instructor import InternalInstructor

    def answer(self: Any) -> Any:
        out = self.llm.call([{"role": "user", "content": self.content}], response_model=self.model)
        return self.model.model_validate_json(out) if isinstance(out, str) else out

    def guard(original: Callable, ask: Callable) -> Callable:
        @functools.wraps(original)
        def method(self, *args, **kwargs):
            if not is_protected(self.llm) or _REQUESTS.has(self.llm, self.content):
                return original(self, *args, **kwargs)
            return ask(self)
        setattr(method, _MARK, True)
        return method

    for name, ask in (("to_pydantic", answer), ("to_pydantic_with_completion", lambda self: (answer(self), None))):
        original = getattr(InternalInstructor, name, None)
        if original is not None and not getattr(original, _MARK, False):
            setattr(InternalInstructor, name, guard(original, ask))


def protect_llm(llm: BaseLLM, *, ward: Ward | None = None) -> BaseLLM:
    if is_protected(llm):
        return llm
    _guard_instructor()
    return protected_copy(llm, _llm_class, _resolve(ward, None))


__all__ = ["wrap_tool", "wrap_tools", "protect_llm"]
