"""Generators and other iterables.

The LLM SDKs take any iterable for a list of messages, texts or parts
(``messages=(to_message(m) for m in rows)``), and a tool can take one, too. The
gate looked only into lists, tuples and sets, so what these give went out raw.
"""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import io
import itertools
import json
from collections import UserList, deque

import pytest

from taintward.sdk import instrumentation as instr
from taintward.sdk.destinations import DEST_EXTERNAL, DEST_INTERNAL, DEST_LLM
from taintward.sdk.integrations import Ward
from taintward.sdk.integrations.llm_clients import protect_anthropic, protect_openai
from taintward.sdk.redact import redact_payload

EMAIL, SSN = "alice@example.com", "234-12-1234"
ASK = f"Write to {EMAIL}"


class Rows:
    """A class of the application that can only be read item by item."""

    def __init__(self, items):
        self._items = items

    def __iter__(self):
        return iter(self._items)


ONCE = {
    "generator": lambda items: (item for item in items),
    "iter": iter,
    "map": lambda items: map(lambda item: item, items),
    "chain": lambda items: itertools.chain(items, []),
}
SHAPES = {
    **ONCE,
    "class": Rows,
    "dict values": lambda items: dict(enumerate(items)).values(),
    "deque": deque,
    "UserList": UserList,
    "tuple": tuple,
}


@pytest.fixture(autouse=True)
def _no_leftover_taint():
    yield
    instr._LOOSE_TAINT.set(None)


# --- LLM clients -------------------------------------------------------------


def _client(name, sent, is_async=False):
    sdk = pytest.importorskip(name)
    base = importlib.import_module(f"{name}._base_client")
    http = getattr(base, "httpx2", None) or base.httpx

    def answer(request):
        path, body = request.url.path, json.loads(request.content)
        sent.append(body)
        if path.endswith("count_tokens"):
            return http.Response(200, json={"input_tokens": 1})
        if path.endswith("/batches"):
            return http.Response(200, json={
                "id": "b", "type": "message_batch", "processing_status": "in_progress", "created_at": "2026-01-01T00:00:00Z",
                "expires_at": "2026-01-02T00:00:00Z", "ended_at": None, "archived_at": None, "cancel_initiated_at": None,
                "results_url": None, "request_counts": {
                    "canceled": 0, "errored": 0, "expired": 0, "processing": 1, "succeeded": 0}})
        if path.endswith("/embeddings"):
            return http.Response(200, json={
                "object": "list", "model": "m", "usage": {"prompt_tokens": 1, "total_tokens": 1},
                "data": [{"object": "embedding", "index": 0, "embedding": [0.5]}]})
        if path.endswith("/moderations"):
            return http.Response(200, json={"id": "mod", "model": "m", "results": []})
        if path.endswith("/responses"):
            return http.Response(200, json={
                "id": "r", "object": "response", "created_at": 1, "model": "m", "status": "completed",
                "parallel_tool_calls": True, "tool_choice": "auto", "tools": [],
                "output": [{"id": "o", "type": "message", "role": "assistant", "status": "completed",
                            "content": [{"type": "output_text", "text": "to <EMAIL_1>", "annotations": []}]}]})
        if name == "openai":
            return http.Response(200, json={
                "id": "c", "object": "chat.completion", "created": 1, "model": "m",
                "choices": [{"index": 0, "finish_reason": "stop",
                             "message": {"role": "assistant", "content": "to <EMAIL_1>"}}]})
        message = {"id": "m", "type": "message", "role": "assistant", "model": "m", "stop_sequence": None,
                   "usage": {"input_tokens": 1, "output_tokens": 1}}
        if not body.get("stream"):
            return http.Response(200, json={**message, "stop_reason": "end_turn",
                                            "content": [{"type": "text", "text": "to <EMAIL_1>"}]})
        events = [{"type": "message_start", "message": {**message, "content": [], "stop_reason": None}},
                  {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
                  {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "to <EMAIL_1>"}},
                  {"type": "content_block_stop", "index": 0},
                  {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None},
                   "usage": {"output_tokens": 1}}, {"type": "message_stop"}]
        return http.Response(200, headers={"content-type": "text/event-stream"}, content="".join(
            f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events))

    transport = http.MockTransport(answer)
    make, web = ((f"Async{'OpenAI' if name == 'openai' else 'Anthropic'}", http.AsyncClient) if is_async else
                 ("OpenAI" if name == "openai" else "Anthropic", http.Client))
    client = getattr(sdk, make)(api_key="test", max_retries=0, http_client=web(transport=transport))
    return (protect_openai if name == "openai" else protect_anthropic)(client, ward=Ward())


def _text(answer):
    if hasattr(answer, "output_text"):
        return answer.output_text
    return answer.choices[0].message.content if hasattr(answer, "choices") else answer.content[0].text


def _user(content):
    return {"role": "user", "content": content}


PART = {"type": "text", "text": ASK}


def _stream(client, **request):
    with client.messages.stream(**request) as stream:
        return stream.get_final_message()


# name -> (SDK, the call, does its answer have a text)
CALLS = {
    "messages": ("anthropic", lambda c, of: c.messages.create(
        model="m", max_tokens=9, messages=of([_user(ASK)])), True),
    "content": ("anthropic", lambda c, of: c.messages.create(
        model="m", max_tokens=9, messages=[_user(of([PART]))]), True),
    "tool result": ("anthropic", lambda c, of: c.messages.create(model="m", max_tokens=9, messages=of([_user(of([
        {"type": "tool_result", "tool_use_id": "t", "content": of([PART])}]))])), True),
    "system": ("anthropic", lambda c, of: c.messages.create(
        model="m", max_tokens=9, system=of([PART]), messages=[_user("hi")]), True),
    "stream helper": ("anthropic", lambda c, of: _stream(c, model="m", max_tokens=9, messages=of([_user(ASK)])), True),
    "count_tokens": ("anthropic", lambda c, of: c.messages.count_tokens(model="m", messages=of([_user(ASK)])), False),
    "batches": ("anthropic", lambda c, of: c.messages.batches.create(requests=of([{
        "custom_id": "1", "params": {"model": "m", "max_tokens": 9, "messages": of([_user(ASK)])}}])), False),
    "chat": ("openai", lambda c, of: c.chat.completions.create(model="m", messages=of([_user(ASK)])), True),
    "chat content": ("openai", lambda c, of: c.chat.completions.create(model="m", messages=[_user(of([PART]))]), True),
    "embeddings": ("openai", lambda c, of: c.embeddings.create(model="m", input=of([ASK])), False),
    "moderations": ("openai", lambda c, of: c.moderations.create(input=of([ASK])), False),
}


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("call", CALLS)
def test_llm_requests(call, shape):
    sdk, send, has_text = CALLS[call]
    sent: list = []
    answer = send(_client(sdk, sent), SHAPES[shape])
    assert EMAIL not in json.dumps(sent)
    assert "Write to " in json.dumps(sent)
    assert not has_text or _text(answer) == f"to {EMAIL}"


@pytest.mark.parametrize("shape", ONCE)
def test_responses_input(shape):
    """The SDK refuses these itself (not JSON). As a list they work."""
    sent: list = []
    answer = _client("openai", sent).responses.create(model="m", input=ONCE[shape]([_user(ASK)]))
    assert EMAIL not in json.dumps(sent) and answer.output_text == f"to {EMAIL}"


@pytest.mark.parametrize("sdk", ["anthropic", "openai"])
def test_async_clients(sdk):
    sent: list = []

    async def ask():
        client = _client(sdk, sent, is_async=True)
        messages = (_user(text) for text in (ASK, "hi"))
        if sdk == "openai":
            return await client.chat.completions.create(model="m", messages=messages)
        return await client.messages.create(model="m", max_tokens=9, messages=messages)
    assert _text(asyncio.run(ask())) == f"to {EMAIL}"
    assert EMAIL not in json.dumps(sent) and [m["content"] for m in sent[0]["messages"]][-1] == "hi"


def test_an_embedding_input_of_another_shape():
    """Servers with the same API take more than strings. Token ids are
    numbers and stay as they are."""
    sent: list = []
    client = _client("openai", sent)
    for given in ([{"text": ASK}, {"image": "https://img.example/a.png"}], [ASK, [1, 2, 3]], [[ASK], [ASK]],
                  [[1, 2], [3]], [5, 6]):
        client.embeddings.create(model="m", input=given)
    assert EMAIL not in json.dumps(sent)
    assert sent[0]["input"][1] == {"image": "https://img.example/a.png"}
    assert [body["input"] for body in sent[3:]] == [[[1, 2], [3]], [5, 6]]


# --- Tools -------------------------------------------------------------------


def _tool(destination, got):
    @instr.instrument_tool(destination=destination)
    def tool(items, **more):
        got.append((items, more))
        return "ok"
    return tool


@pytest.mark.parametrize("shape", ONCE)
def test_a_tool_gets_an_iterator_without_the_values(shape):
    got: list = []
    _tool(DEST_EXTERNAL, got)(ONCE[shape]([ASK, "hi", {"ssn": 234121234}]))
    items = got[0][0]
    assert next(items) == "Write to [PII]"  # an iterator, as it was given
    assert list(items) == ["hi", {"ssn": "[PII]"}]


@pytest.mark.parametrize("give", [list, iter])
def test_inside_of_other_arguments(give):
    got: list = []
    _tool(DEST_EXTERNAL, got)([give([ASK])], rows={"to": give([(EMAIL, 1)])}, names=("x", give([SSN])))
    items, more = got[0]
    assert [list(i) for i in items] == [["Write to [PII]"]]
    assert list(more["rows"]["to"]) == [("[PII]", 1)]
    assert more["names"][0] == "x" and list(more["names"][1]) == ["[PII]"]


def test_an_internal_tool_gets_tokens():
    got: list = []
    _tool(DEST_INTERNAL, got)(x for x in [EMAIL])
    token, = got[0][0]
    assert token != EMAIL and "@" in token


def test_dict_views_keep_their_order():
    got: list = []
    people = {"zoe": EMAIL, "adam": "x", "mia": "y", "bob": "z"}
    _tool(DEST_EXTERNAL, got)(people.values(), names=people.keys(), pairs=people.items())
    items, more = got[0]
    assert list(items) == ["[PII]", "x", "y", "z"]
    assert list(more["names"]) == ["zoe", "adam", "mia", "bob"]
    assert list(more["pairs"]) == [("zoe", "[PII]"), ("adam", "x"), ("mia", "y"), ("bob", "z")]


def test_an_async_tool():
    got: list = []

    @instr.instrument_tool(destination=DEST_EXTERNAL)
    async def tool(items):
        got.extend(items)
    asyncio.run(tool(ASK for _ in range(3)))
    assert got == ["Write to [PII]"] * 3


def test_dry_run_gives_all_items(monkeypatch):
    monkeypatch.setattr(instr, "DRY_RUN", True)
    got: list = []
    _tool(DEST_EXTERNAL, got)(x for x in [ASK, "hi"])
    assert list(got[0][0]) == [ASK, "hi"]


def test_what_the_gate_leaves_alone():
    """An open file has to stay the same object, and some iterators never end."""
    got: list = []
    file, count = io.StringIO("one\ntwo\n"), itertools.count(1)
    _tool(DEST_EXTERNAL, got)(file, count=count)
    assert got[0][0] is file and file.tell() == 0
    assert got[0][1]["count"] is count and next(count) == 1


def test_an_error_of_the_generator_reaches_the_caller():
    def rows():
        yield "a"
        raise LookupError("no more rows")
    got: list = []
    with pytest.raises(LookupError, match="no more rows"):
        _tool(DEST_EXTERNAL, got)(rows())
    assert not got


def test_a_list_that_holds_itself_is_still_refused():
    loop: list = [ASK]
    loop.append(loop)
    got: list = []
    with pytest.raises((ValueError, RecursionError)):
        _tool(DEST_EXTERNAL, got)(loop)
    assert not got


@pytest.mark.parametrize("destination", [DEST_EXTERNAL, DEST_LLM])
def test_redact_payload(destination):
    out = redact_payload({"rows": (x for x in [ASK, "hi"]), "n": 1}, destination)
    assert next(out["rows"]).startswith("Write to [") and list(out["rows"]) == ["hi"] and out["n"] == 1
