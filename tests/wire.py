"""A fake network under every HTTP client, for the tests of the frameworks.

A framework has more ways to reach a provider than the call for an answer: it
counts the tokens first, or asks for a structured answer with a client of its
own. A fake model does not see those requests. This one sees all of them.

``Wire`` answers for OpenAI, Anthropic and Gemini. The model behind it calls
the tool ``lookup`` when it is offered and was not called yet, gives a
structured answer when it is asked for one, and else says a text. It repeats
the placeholders that it was sent."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import socket
from importlib import metadata
from typing import Any

import pytest

SSN = "234-12-1234"
BOB = "bob@example.com"


def another_process(monkeypatch: Any) -> None:
    """Go on as a process that has seen none of the earlier requests."""
    from taintward.sdk.integrations import _history
    for memory in ("_SENT", "_ANSWERS", "_KEPT", "_NAMES"):
        monkeypatch.setattr(_history, memory, _history._Memory(10_000_000))


class Wire:
    def __init__(self) -> None:
        self.sent: list[tuple[str, str]] = []  # address and body of each request
        self._kept: dict[Any, list] = {}  # conversations that the provider keeps

    # -- what the tests ask ----------------------------------------------------

    def raw(self) -> list[str]:
        """The addresses that got a real value."""
        return [url for url, body in self.sent if SSN in body or BOB in body]

    def paths(self) -> list[str]:
        return [url.split("?")[0].split("/", 3)[-1] for url, _ in self.sent]

    def bodies(self, end: str) -> list[dict]:
        return [json.loads(body) for url, body in self.sent if url.split("?")[0].endswith(end)]

    # -- the network -------------------------------------------------------------

    def install(self, monkeypatch) -> None:
        for name in ("httpx", "httpx2"):
            try:
                hx = __import__(name)
            except ImportError:
                continue
            self._patch(monkeypatch, hx)
        try:  # its async client can use aiohttp, which goes around httpx
            from google.genai import _api_client
            monkeypatch.setattr(_api_client, "has_aiohttp", False, raising=False)
        except ImportError:
            pass
        connect = socket.socket.connect

        def no_network(sock, address, *args):
            if isinstance(address, tuple):
                raise OSError(f"no network in this test: {address}")
            return connect(sock, address, *args)
        monkeypatch.setattr(socket.socket, "connect", no_network)

    def _patch(self, monkeypatch, hx) -> None:
        def reply(request, body: bytes):
            text = body.decode("utf-8", "replace")
            self.sent.append((str(request.url), text))
            data = json.loads(text) if text[:1] == "{" else {}
            if "enerateContent" in str(request.url) and not _signed(data):
                return hx.Response(400, json={"error": {"code": 400, "status": "INVALID_ARGUMENT", "message": (
                    "Function call is missing a thought_signature in functionCall parts.")}}, request=request)
            kind, content = self.answer(str(request.url), data)
            return hx.Response(200, headers={"content-type": kind}, content=content, request=request)

        def handle(_self, request):
            return reply(request, b"".join(request.stream))

        async def ahandle(_self, request):
            return reply(request, b"".join([part async for part in request.stream]))
        monkeypatch.setattr(hx.HTTPTransport, "handle_request", handle)
        monkeypatch.setattr(hx.AsyncHTTPTransport, "handle_async_request", ahandle)

    # -- the model ----------------------------------------------------------------

    def answer(self, url: str, body: dict) -> tuple[str, bytes]:
        path = url.split("?")[0]
        for end, fixed in _FIXED.items():
            if path.endswith(end):
                return "application/json", json.dumps(fixed).encode()
        if path.endswith("/speech"):
            return "audio/mpeg", b"sound"
        make = next((make for end, make in _MAKERS.items() if path.endswith(end)), None)
        assert make is not None, f"the fake network does not know {url}"
        if make is _interactions:
            body["input"] = [*self._kept.get(body.get("previous_interaction_id"), []), *body["input"]]
        say = _say(body)
        events = make(body, say, "stream" in path or bool(body.get("stream")))
        if make is _interactions:
            self._kept[f"int_{len(body['input'])}"] = [*body["input"], {"said": say}]
        if isinstance(events, dict):
            return "application/json", json.dumps(events).encode()
        return "text/event-stream", "".join(events).encode()


@pytest.fixture
def wire(monkeypatch):
    it = Wire()
    it.install(monkeypatch)
    for name in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY"):
        monkeypatch.setenv(name, "test")
    return it


def pydantic_ai_openai() -> Any:
    """Pydantic AI's module with its OpenAI models. They need a newer SDK than
    some other frameworks allow."""
    pytest.importorskip("pydantic_ai")
    pytest.importorskip("openai")
    if tuple(map(int, metadata.version("openai").split(".")[:2])) < (3, 31):
        pytest.skip("Pydantic AI's OpenAI models need openai 3.31")
    from pydantic_ai.models import openai
    return openai


# Answers in which nothing depends on the request, by the end of the address.
_FIXED: dict[str, Any] = {
    "/count_tokens": {"input_tokens": 9},
    ":countTokens": {"totalTokens": 9},
    "/input_tokens": {"input_tokens": 9, "object": "response.input_tokens"},
    "/moderations": {"id": "m", "model": "m", "results": [
        {"flagged": False, "categories": {}, "category_scores": {}, "category_applied_input_types": {}}]},
    "/images/generations": {"created": 1, "data": [{"url": "https://a.example/1.png"}]},
    "/images/edits": {"created": 1, "data": [{"url": "https://a.example/2.png"}]},
    "/embeddings": {"object": "list", "model": "m", "data": [{"object": "embedding", "index": 0, "embedding": [0.5]}],
                    "usage": {"prompt_tokens": 1, "total_tokens": 1}},
    "/files": {"id": "file-1", "object": "file", "bytes": 1, "created_at": 1, "filename": "batch.jsonl",
               "purpose": "batch", "status": "processed"},
    # what Gemini says about a model
    "/gemini-2.5-flash": {"name": "models/gemini-2.5-flash", "displayName": "Gemini", "inputTokenLimit": 1048576,
                          "outputTokenLimit": 65536, "supportedGenerationMethods": ["generateContent"]},
}


def _tools(body: dict) -> list[str]:
    names = []
    for tool in body.get("tools") or []:
        names += [f["name"] for f in tool.get("functionDeclarations") or [] if "name" in f]
        name = (tool.get("function") or tool).get("name")
        names += [name] if name else []
    return names


def _say(body: dict) -> tuple[str, dict] | str:
    """A text, or the name and arguments of a function call."""
    said = json.dumps(body, ensure_ascii=False)
    names = re.findall(r"<(?:SSN|EMAIL|PII)_\d{1,6}>", said)
    ssn = next((n for n in names if n.startswith("<SSN")), "no number")
    who = next((n for n in names if n.startswith("<EMAIL")), "nobody")
    tools = _tools(body)
    done = re.search(r'"(?:tool_result|functionResponse|function_call_output|tool_call_id|function_result)"', said)
    if "lookup" in tools and not done:
        return "lookup", {"who": who}
    other = [name for name in tools if name != "lookup"]
    if other:
        return other[0], {"ssn": ssn}
    config = body.get("generationConfig") or {}
    if (body.get("response_format") or config.get("responseMimeType") == "application/json"
            or (body.get("text") or {}).get("format", {}).get("type", "text") != "text"
            or body.get("output_format") or (body.get("output_config") or {}).get("format")):
        return json.dumps({"ssn": ssn})
    return f"It is {ssn}, for {who}."


def _cut(text: str) -> list[str]:
    return [text[i:i + 5] for i in range(0, len(text), 5)]


def _event(data: dict, name: str = "") -> str:
    return (f"event: {name}\n" if name else "") + f"data: {json.dumps(data)}\n\n"


def _chat(body: dict, say: Any, stream: bool) -> Any:
    base = {"id": "c", "created": 1, "model": body["model"]}
    usage = {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
    end = "stop" if isinstance(say, str) else "tool_calls"
    if not stream:
        message: dict[str, Any] = {"role": "assistant", "content": say}
        if not isinstance(say, str):
            message = {"role": "assistant", "content": None, "tool_calls": [
                {"id": "call_1", "type": "function", "function": {"name": say[0], "arguments": json.dumps(say[1])}}]}
        return {**base, "object": "chat.completion", "usage": usage,
                "choices": [{"index": 0, "finish_reason": end, "message": message}]}

    def chunk(delta: dict, finish: str | None = None) -> str:
        return _event({**base, "object": "chat.completion.chunk",
                       "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})
    if isinstance(say, str):
        parts = [chunk({"content": t}) for t in _cut(say)]
    else:
        parts = [chunk({"tool_calls": [{"index": 0, "id": "call_1", "type": "function",
                                        "function": {"name": say[0], "arguments": ""}}]}),
                 *(chunk({"tool_calls": [{"index": 0, "function": {"arguments": t}}]})
                   for t in _cut(json.dumps(say[1])))]
    last = {**base, "object": "chat.completion.chunk", "choices": [], "usage": usage}
    return [chunk({"role": "assistant", "content": ""}), *parts, chunk({}, end), _event(last), "data: [DONE]\n\n"]


def _rerank(body: dict, _say: Any, _stream: bool) -> dict:
    best = {"index": 0, "relevance_score": 0.5}
    if body.get("return_documents"):
        first = body["documents"][0]
        best["document"] = first if isinstance(first, dict) else {"text": first}
    return {"id": "r", "results": [best], "meta": {}}


def _completions(body: dict, say: Any, _stream: bool) -> dict:
    return {"id": "t", "object": "text_completion", "created": 1, "model": body["model"],
            "choices": [{"index": 0, "text": say, "finish_reason": "stop", "logprobs": None}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}


def _responses(body: dict, say: Any, stream: bool) -> Any:
    usage = {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2,
             "input_tokens_details": {"cached_tokens": 0}, "output_tokens_details": {"reasoning_tokens": 0}}
    if isinstance(say, str):
        item = {"id": "msg_1", "type": "message", "role": "assistant", "status": "completed",
                "content": [{"type": "output_text", "text": say, "annotations": []}]}
    else:
        item = {"id": "fc_1", "type": "function_call", "call_id": "call_1", "name": say[0],
                "arguments": json.dumps(say[1]), "status": "completed"}
    answer = {"id": "resp_1", "object": "response", "created_at": 1, "model": body["model"],
              "status": "completed", "output": [item], "parallel_tool_calls": True, "tool_choice": "auto",
              "tools": [], "usage": usage, "text": body.get("text") or {"format": {"type": "text"}}}
    if not stream:
        return answer
    at = {"output_index": 0, "item_id": item["id"]}
    events: list[dict] = [{"type": "response.created",
                           "response": {**answer, "status": "in_progress", "output": []}}]
    if isinstance(say, str):
        at["content_index"] = 0
        events += [
            {"type": "response.output_item.added", "output_index": 0,
             "item": {**item, "content": [], "status": "in_progress"}},
            {"type": "response.content_part.added", "part": {**item["content"][0], "text": ""}, **at},
            *({"type": "response.output_text.delta", "delta": t, "logprobs": [], **at} for t in _cut(say)),
            {"type": "response.output_text.done", "text": say, "logprobs": [], **at},
            {"type": "response.content_part.done", "part": item["content"][0], **at}]
    else:
        events += [
            {"type": "response.output_item.added", "output_index": 0,
             "item": {**item, "arguments": "", "status": "in_progress"}},
            *({"type": "response.function_call_arguments.delta", "delta": t, **at} for t in _cut(item["arguments"])),
            {"type": "response.function_call_arguments.done", "arguments": item["arguments"], "name": say[0], **at}]
    events += [{"type": "response.output_item.done", "output_index": 0, "item": item},
               {"type": "response.completed", "response": answer}]
    return [_event({**e, "sequence_number": n}, e["type"]) for n, e in enumerate(events)]


def _compact(body: dict, _say: Any, _stream: bool) -> dict:
    return {"id": "resp_c", "object": "response.compaction", "created_at": 1,
            "output": [{"type": "compaction", "id": "cmp_1", "encrypted_content": "gAAAA-sealed"}],
            "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2,
                      "input_tokens_details": {"cached_tokens": 0}, "output_tokens_details": {"reasoning_tokens": 0}}}


def _messages(body: dict, say: Any, stream: bool) -> Any:
    block = ({"type": "text", "text": say} if isinstance(say, str)
             else {"type": "tool_use", "id": "toolu_1", "name": say[0], "input": say[1]})
    end = "end_turn" if isinstance(say, str) else "tool_use"
    if (body.get("compaction") or {}).get("type") == "summarize":
        block, end = {"type": "compaction", "content": f"Summary: {say}", "signature": "sig"}, "compaction"
    answer = {"id": "msg_1", "type": "message", "role": "assistant", "model": body["model"], "content": [block],
              "stop_reason": end, "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}}
    if not stream:
        return answer
    start: dict
    if block["type"] == "compaction":  # comes as a whole
        start, deltas = block, []
    elif isinstance(say, str):
        start = {"type": "text", "text": ""}
        deltas = [{"type": "text_delta", "text": t} for t in _cut(say)]
    else:
        start = {**block, "input": {}}
        deltas = [{"type": "input_json_delta", "partial_json": t} for t in _cut(json.dumps(say[1]))]
    events = [{"type": "message_start", "message": {**answer, "content": [], "stop_reason": None}},
              {"type": "content_block_start", "index": 0, "content_block": start},
              *({"type": "content_block_delta", "index": 0, "delta": d} for d in deltas),
              {"type": "content_block_stop", "index": 0},
              {"type": "message_delta", "delta": {"stop_reason": end, "stop_sequence": None},
               "usage": {"output_tokens": 1}},
              {"type": "message_stop"}]
    return [_event(e, e["type"]) for e in events]


def _signature(call: dict) -> str:
    text = json.dumps([call["name"], call.get("args")], sort_keys=True)
    return base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()


def _signed(body: dict) -> bool:
    """Gemini signs its function calls, and refuses a request that sends one
    back without the signature. (This one also looks at the arguments: they
    have to be what the model wrote.)"""
    return all((p.get("thoughtSignature") or "").replace("-", "+").replace("_", "/") == _signature(p["functionCall"])
               for c in body.get("contents") or [] for p in c.get("parts") or [] if "functionCall" in p)


def _gemini(body: dict, say: Any, stream: bool) -> Any:
    def answer(part: dict, finish: str | None = "STOP") -> dict:
        return {"candidates": [{"content": {"role": "model", "parts": [part]}, "index": 0,
                                **({"finishReason": finish} if finish else {})}],
                "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1, "totalTokenCount": 2}}
    if not isinstance(say, str):
        call = {"name": say[0], "args": say[1]}
        whole = answer({"functionCall": call, "thoughtSignature": _signature(call)})
        return [_event(whole)] if stream else whole
    if not stream:
        return answer({"text": say})
    parts = _cut(say)
    return [_event(answer({"text": t}, "STOP" if n == len(parts) else None)) for n, t in enumerate(parts, 1)]


def _interactions(body: dict, say: Any, stream: bool) -> Any:
    step = ({"type": "model_output", "content": [{"type": "text", "text": say}]} if isinstance(say, str) else
            {"type": "function_call", "id": "call_1", "name": say[0], "arguments": say[1]})
    whole = {"id": f"int_{len(body['input'])}", "object": "interaction", "model": body["model"], "steps": [step],
             "status": "completed" if isinstance(say, str) else "requires_action",
             "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z",
             "usage": {"total_input_tokens": 1, "total_output_tokens": 1, "total_tokens": 2}}
    if not stream:
        return whole
    if isinstance(say, str):
        start: dict = {"type": "model_output", "content": []}
        deltas = [{"type": "text", "text": t} for t in _cut(say)]
    else:
        start = {**step, "arguments": {}}
        deltas = [{"type": "arguments_delta", "arguments": t} for t in _cut(json.dumps(say[1]))]
    events = [{"event_type": "interaction.created", "interaction": {**whole, "status": "in_progress", "steps": []}},
              {"event_type": "step.start", "index": 0, "step": start},
              *({"event_type": "step.delta", "index": 0, "delta": d} for d in deltas),
              {"event_type": "step.stop", "index": 0},
              {"event_type": "interaction.completed", "interaction": whole}]
    return [_event(e, e["event_type"]) for e in events]


# By the end of the address: the first that fits.
_MAKERS = {"/chat/completions": _chat, "/completions": _completions, "/responses": _responses, "/compact": _compact,
           "/messages": _messages, "enerateContent": _gemini, "/interactions": _interactions, "/rerank": _rerank}
