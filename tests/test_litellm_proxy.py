"""The LiteLLM proxy guardrail on every endpoint of the proxy (offline).

The proxy hands the hook the request of any endpoint, and the answer in the
format of that endpoint: typed events for ``/v1/responses``, the raw bytes of
the event stream for ``/v1/messages`` and Gemini's own API. The shapes here
are the ones that a running proxy passed to the hook."""

from __future__ import annotations

import asyncio
import inspect
import json

import pytest

pytest.importorskip("litellm")

from taintward.sdk.integrations import Ward  # noqa: E402
from taintward.sdk.integrations.litellm import TaintwardGuardrail  # noqa: E402

SSN = "234-12-1234"
EMAIL = "alice.lee@example.com"
ASK = f"My SSN is {SSN}, mail {EMAIL}."
SAYS = "Your number is <SSN_1>, mail <EMAIL_1>."
WANT = f"Your number is {SSN}, mail {EMAIL}."
ARGS, ARGS_WANT = '{"ssn": "<SSN_1>"}', {"ssn": SSN}


@pytest.fixture
def guard():
    return TaintwardGuardrail(ward=Ward(), guardrail_name="taintward")


def pre(guard, call_type, data):
    # what the proxy adds itself: the newer endpoints keep ``metadata`` for the provider
    own = "metadata" if call_type in OLD else "litellm_metadata"
    data = {**data, own: {"user_api_key": "k"}, "litellm_call_id": "c"}
    return asyncio.run(guard.async_pre_call_hook(None, None, data, call_type))


def sent(data) -> str:
    return json.dumps({k: v for k, v in data.items() if k not in ("litellm_metadata", "litellm_call_id")})


OLD = ("acompletion", "atext_completion", "aembedding", "moderation", "image_generation", "aspeech",
       "rerank", "agenerate_content", "agenerate_content_stream")
PARTS = [{"type": "input_text", "text": ASK}]
REQUESTS = {
    "chat": ("acompletion", {"messages": [{"role": "user", "content": ASK}], "user": EMAIL}),
    "responses": ("aresponses", {"input": ASK}),
    "responses items": ("aresponses", {"input": [{"role": "user", "content": PARTS}]}),
    "responses instructions": ("aresponses", {"instructions": ASK, "input": "hi", "metadata": {"who": EMAIL}}),
    "messages": ("anthropic_messages", {"max_tokens": 9, "messages": [{"role": "user", "content": ASK}]}),
    "messages system": ("anthropic_messages", {"max_tokens": 9, "system": ASK, "messages": [
        {"role": "user", "content": "hi"}]}),
    "messages system blocks": ("anthropic_messages", {"max_tokens": 9, "system": [
        {"type": "text", "text": ASK}], "messages": [{"role": "user", "content": "hi"}]}),
    "completions": ("atext_completion", {"prompt": ASK, "suffix": EMAIL}),
    "completions list": ("atext_completion", {"prompt": [ASK, "x"]}),
    "gemini": ("agenerate_content", {"contents": [{"role": "user", "parts": [{"text": ASK}]}, {
        "role": "model", "parts": [{"functionCall": {"name": "lookup", "args": {"name": EMAIL, "id": SSN}}}]}, {
        "role": "user", "parts": [{"functionResponse": {"name": "lookup", "response": {"id": SSN}}}]}]}),
    "gemini system": ("agenerate_content", {"systemInstruction": {"parts": [{"text": ASK}]}, "contents": [
        {"role": "user", "parts": [{"text": "hi"}]}]}),
    "embeddings": ("aembedding", {"input": [ASK, "x"]}),
    "moderations": ("moderation", {"input": ASK}),
    "images": ("image_generation", {"prompt": ASK, "messages": [{"role": "user", "content": ASK}]}),
    "speech": ("aspeech", {"input": ASK, "voice": "alloy"}),
    "rerank": ("rerank", {"query": ASK, "documents": [ASK, {"text": ASK}]}),
    "vector store search": ("avector_store_search", {"query": ASK}),
    "an endpoint of a later version": ("anew_thing", {"prompt": ASK, "input": ASK}),
}


@pytest.mark.parametrize("name", REQUESTS)
def test_no_private_value_goes_to_the_provider(guard, name):
    call_type, request = REQUESTS[name]
    data = pre(guard, call_type, {"model": "m", **request})
    assert SSN not in sent(data) and EMAIL not in sent(data)
    # and nothing else is lost
    assert set(request) <= set(data) and data["model"] == "m"
    assert {k: v for k, v in data.items() if isinstance(v, int)} == {
        k: v for k, v in request.items() if isinstance(v, int)}


@pytest.mark.parametrize("name", REQUESTS)
def test_the_id_of_the_user_does_not_go_to_the_provider(guard, name):
    call_type, request = REQUESTS[name]
    who = {"safety_identifier": EMAIL, "prompt_cache_key": f"{EMAIL}/chat"}
    data = pre(guard, call_type, {"model": "m", **request, "user": EMAIL, **who, "extra_body": {**who, "top_k": 3}})
    assert EMAIL not in sent(data) and SSN not in sent(data)
    assert set(who) <= set(data) and data["user"]
    assert set(data["extra_body"]) == {*who, "top_k"} and data["extra_body"]["top_k"] == 3


@pytest.mark.parametrize("name", REQUESTS)
def test_a_request_without_personal_data_stays_as_it_is(guard, name):
    call_type, request = REQUESTS[name]
    request = json.loads(json.dumps(request).replace(ASK, "Hello there.").replace(EMAIL, "x").replace(SSN, "7"))
    data = pre(guard, call_type, {"model": "m", **request})
    assert {k: v for k, v in data.items() if k in request} == request
    assert "taintward" not in json.dumps(data) and not guard._pending


@pytest.mark.parametrize("name", ["responses instructions", "messages system"])
def test_the_request_id_does_not_go_to_the_provider(guard, name):
    """On these endpoints ``metadata`` is a field of the provider's API."""
    call_type, request = REQUESTS[name]
    data = pre(guard, call_type, {"model": "m", **request})
    assert "taintward" not in sent(data) and guard._pending


@pytest.mark.parametrize("name", ["messages", "messages system", "messages system blocks"])
def test_the_line_for_the_model_is_in_the_system_prompt(guard, name):
    """The Messages API has no system role at the start of ``messages``."""
    call_type, request = REQUESTS[name]
    data = pre(guard, call_type, {"model": "m", **request})
    assert [m["role"] for m in data["messages"]] == ["user"]
    assert "Copy each placeholder" in json.dumps(data["system"])


def test_the_line_for_the_model_in_the_other_formats(guard):
    def ask(name):
        call_type, request = REQUESTS[name]
        return pre(guard, call_type, {"model": "m", **request})
    assert "Copy each placeholder" in ask("responses")["instructions"]
    assert "Copy each placeholder" in ask("chat")["messages"][0]["content"]
    for name in ("gemini", "gemini system"):
        assert "Copy each placeholder" in ask(name)["systemInstruction"]["parts"][-1]["text"]
    # a prompt that no chat model reads stays without it
    for name in ("completions", "images", "speech", "moderations", "rerank", "embeddings"):
        assert "Copy each" not in sent(ask(name)), name


@pytest.mark.parametrize("name", ["embeddings", "moderations", "speech", "rerank", "vector store search"])
def test_nothing_is_kept_when_no_answer_text_comes_back(guard, name):
    call_type, request = REQUESTS[name]
    pre(guard, call_type, {"model": "m", **request})
    assert not guard._pending


def test_embeddings_are_masked_like_in_the_sdk(guard):
    call_type, request = REQUESTS["embeddings"]
    data = pre(guard, call_type, {"model": "m", **request})
    assert data["input"] == ["My SSN is [PII], mail [PII].", "x"]


# --- answers -----------------------------------------------------------------


def _responses_answer(done=True):
    say = {"type": "message", "id": "m1", "role": "assistant", "status": "completed", "content": [
        {"type": "output_text", "text": SAYS, "annotations": []}]}
    call = {"type": "function_call", "id": "f1", "call_id": "c1", "name": "lookup", "arguments": ARGS,
            "status": "completed"}
    return {"id": "resp_1", "object": "response", "created_at": 1, "model": "m", "output": [say, call] if done else [],
            "status": "completed" if done else "in_progress", "parallel_tool_calls": True, "tool_choice": "auto",
            "tools": [], "error": None, "incomplete_details": None, "instructions": None, "metadata": {},
            "temperature": 1, "top_p": 1}


def _message_answer(blocks=True):
    return {"id": "msg_1", "type": "message", "role": "assistant", "model": "m", "stop_reason": "tool_use",
            "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}, "content": [
                {"type": "text", "text": SAYS},
                {"type": "tool_use", "id": "t1", "name": "lookup", "input": json.loads(ARGS)}] if blocks else []}


def _gemini_answer(text=SAYS, call=True):
    return {"candidates": [{"index": 0, "finishReason": "STOP", "content": {"role": "model", "parts": [
        {"text": text}, *([{"functionCall": {"name": "lookup", "args": json.loads(ARGS)}}] if call else [])]}}]}


def answer_of(name):
    from litellm.types.llms.openai import ResponsesAPIResponse
    from litellm.types.utils import TextCompletionResponse
    if name == "responses":
        return ResponsesAPIResponse(**_responses_answer())
    if name == "messages":
        return _message_answer()
    if name == "completions":
        return TextCompletionResponse(id="x", model="m", choices=[{"index": 0, "text": SAYS, "finish_reason": "stop"}])
    return _gemini_answer()


@pytest.mark.parametrize("name", ["responses", "messages", "completions", "gemini"])
def test_the_client_gets_the_real_values_back(guard, name):
    call_type, request = REQUESTS[name]
    data = pre(guard, call_type, {"model": "m", **request})
    was = answer_of(name)
    out = asyncio.run(guard.async_post_call_success_hook(data, None, was))
    assert type(out) is type(was)
    text = json.dumps(out if isinstance(out, dict) else out.model_dump())
    assert WANT in text and "<SSN_1>" not in text and "<EMAIL_1>" not in text
    if name != "completions":
        assert text.count(SSN) == 2  # in the text and in the arguments of the call
    # the proxy logs its own object: it keeps the placeholders
    assert SSN not in json.dumps(was if isinstance(was, dict) else was.model_dump())
    assert not guard._pending


# --- streams -----------------------------------------------------------------


def _split(text, n=5):
    return [text[i:i + n] for i in range(0, len(text), n)]


def _message_events(says=SAYS, args=ARGS):
    yield {"type": "message_start", "message": {**_message_answer(False), "stop_reason": None}}
    yield {"type": "ping"}
    yield {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}
    for t in _split(says):
        yield {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": t}}
    yield {"type": "content_block_stop", "index": 0}
    yield {"type": "content_block_start", "index": 1, "content_block": {
        "type": "tool_use", "id": "t1", "name": "lookup", "input": {}}}
    for t in _split(args):
        yield {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": t}}
    yield {"type": "content_block_stop", "index": 1}
    yield {"type": "message_delta", "delta": {"stop_reason": "tool_use", "stop_sequence": None},
           "usage": {"output_tokens": 1}}
    yield {"type": "message_stop"}


def _gemini_events():
    for t in _split(SAYS):
        yield {"candidates": [{"index": 0, "content": {"role": "model", "parts": [{"text": t}]}}]}
    yield _gemini_answer("")


def _frames(name, end="\n\n", **text):
    line = end[:len(end) // 2]
    if name == "messages":
        return [f"event: {e['type']}{line}data: {json.dumps(e)}{end}".encode() for e in _message_events(**text)]
    return [f"data: {json.dumps(e)}{end}".encode() for e in _gemini_events()]


def _read(name, raw: bytes):
    """What a client reads: the text and the arguments of the call."""
    text, args = "", ""
    for frame in raw.decode().replace("\r\n", "\n").split("\n\n"):
        lines = dict(line.split(": ", 1) for line in frame.splitlines() if ": " in line)
        if "data" not in lines:
            continue
        e = json.loads(lines["data"])
        assert lines.get("event", e.get("type")) == e.get("type")
        text += e.get("delta", {}).get("text", "")
        args += e.get("delta", {}).get("partial_json", "")
        for c in e.get("candidates", ()):
            text += "".join(p.get("text", "") for p in c["content"]["parts"])
            args += "".join(json.dumps(p["functionCall"]["args"]) for p in c["content"]["parts"] if "functionCall" in p)
    return text, json.loads(args)


def stream(guard, data, chunks):
    async def provider():
        for c in chunks:
            yield c

    async def client():
        return [c async for c in guard.async_post_call_streaming_iterator_hook(None, provider(), data)]
    return asyncio.run(client())


@pytest.mark.parametrize("cut", ["frames", "one", 1, 7, 64])
@pytest.mark.parametrize("name,end", [("messages", "\n\n"), ("gemini", "\n\n"), ("gemini", "\r\n\r\n")])
def test_an_event_stream_is_restored(guard, name, end, cut):
    call_type, request = REQUESTS[name]
    data = pre(guard, call_type, {"model": "m", "stream": True, **request})
    frames = _frames(name, end)
    whole = b"".join(frames)
    chunks = {"frames": frames, "one": [whole]}.get(cut) or [
        whole[i:i + cut] for i in range(0, len(whole), cut)]
    out = stream(guard, data, chunks)
    assert all(isinstance(c, bytes) and c for c in out)
    assert _read(name, b"".join(out)) == (WANT, ARGS_WANT)
    assert not guard._pending


@pytest.mark.parametrize("cut", ["one", 7])
def test_other_text_in_a_stream_stays(guard, cut):
    says, args = "Use <b>\u00e9 \u4e2d</b> if 1 < 2, or person <SSN", '{"n": 1.10, "html": "<i>"}'
    frames = _frames("messages", says=says, args=args)
    whole = b": a comment\n\n" + b"".join(frames).replace(b"\\u4e2d", "\u4e2d".encode()) + b"data: [DONE]\n\n"
    chunks = [whole] if cut == "one" else [whole[i:i + cut] for i in range(0, len(whole), cut)]
    call_type, request = REQUESTS["messages"]
    data = pre(guard, call_type, {"model": "m", "stream": True, **request})
    out = b"".join(stream(guard, data, chunks))
    # A word or a "<" is held back until it is clear that it is no placeholder.
    assert _read("messages", out.replace(b"data: [DONE]\n\n", b"")) == (says, json.loads(args))
    assert out.startswith(b": a comment\n\n") and out.endswith(b"data: [DONE]\n\n")
    # Nothing was replaced in the request: every byte stays.
    data = pre(guard, call_type, {"model": "m", "stream": True, "messages": [{"role": "user", "content": "hi"}]})
    assert b"".join(stream(guard, data, chunks)) == whole


def test_a_stream_that_is_cut_off_loses_nothing(guard):
    call_type, request = REQUESTS["messages"]
    data = pre(guard, call_type, {"model": "m", "stream": True, **request})
    frames = _frames("messages")
    cut = next(i for i, f in enumerate(frames) if b"<" in f) + 1  # in the middle of a placeholder
    out = b"".join(stream(guard, data, [*frames[:cut], b"event: content_blo"]))
    assert out.endswith(b"event: content_blo")
    text = "".join(json.loads(line[6:]).get("delta", {}).get("text", "")
                   for line in out.decode().splitlines() if line.startswith("data: "))
    assert SAYS.startswith(text) and text.endswith("<") or "<S" in text


def test_a_responses_stream_is_restored(guard):
    from litellm.types.llms import openai as o
    call_type, request = REQUESTS["responses"]
    data = pre(guard, call_type, {"model": "m", "stream": True, **request})
    at = {"item_id": "m1", "output_index": 0, "content_index": 0}
    call = {"item_id": "f1", "output_index": 1}
    full = _responses_answer()
    source = [
        o.ResponseCreatedEvent(type="response.created", response=o.ResponsesAPIResponse(**_responses_answer(False))),
        *(o.OutputTextDeltaEvent(type="response.output_text.delta", delta=t, **at) for t in _split(SAYS)),
        o.OutputTextDoneEvent(type="response.output_text.done", text=SAYS, **at),
        *(o.FunctionCallArgumentsDeltaEvent(type="response.function_call_arguments.delta", delta=t, **call)
          for t in _split(ARGS)),
        o.FunctionCallArgumentsDoneEvent(type="response.function_call_arguments.done", arguments=ARGS, **call),
        o.ResponseCompletedEvent(type="response.completed", response=o.ResponsesAPIResponse(**full))]
    out = stream(guard, data, source)
    assert "".join(e.delta for e in out if e.type == "response.output_text.delta") == WANT
    assert json.loads("".join(e.delta for e in out if "arguments.delta" in e.type)) == ARGS_WANT
    assert [e.text for e in out if e.type == "response.output_text.done"] == [WANT]
    last = json.dumps(out[-1].model_dump())
    assert last.count(SSN) == 2 and "<SSN_1>" not in last
    assert SSN not in json.dumps(source[-1].model_dump())  # the proxy logs its own


def test_a_completions_stream_is_restored(guard):
    from litellm.types.utils import TextCompletionResponse
    call_type, request = REQUESTS["completions"]
    data = pre(guard, call_type, {"model": "m", "stream": True, **request})
    out = stream(guard, data, [
        TextCompletionResponse(id="x", model="m", choices=[{"index": 0, "text": t, "finish_reason": None}])
        for t in _split(SAYS)])
    assert "".join(c.choices[0].text for c in out) == WANT


# An answer that a program reads: "<" written as \u003c, a link in front of the
# value, and a number that must stay 1.10.
JSON_SAYS = r'{"url":"https://ok.example/","ssn":"\u003cSSN_1\u003e","price":1.10}'
JSON_WANT = '{"url":"https://ok.example/","ssn":"' + SSN + '","price":1.10}'
JSON_ASKED = {
    "chat": {"response_format": {"type": "json_object"}},
    "responses": {"text": {"format": {"type": "json_schema"}}},
    "messages": {"output_config": {"format": {"type": "json_schema"}}},
    "gemini": {"config": {"responseMimeType": "application/json"}},
}


@pytest.mark.parametrize("name", JSON_ASKED)
def test_a_json_answer_stays_as_written(guard, name):
    from litellm.types.llms.openai import OutputTextDeltaEvent
    from litellm.types.utils import ModelResponseStream
    call_type, request = REQUESTS[name]
    request = {"model": "m", **request, **JSON_ASKED[name]}
    whole = {
        "chat": {"choices": [{"message": {"role": "assistant", "content": JSON_SAYS}}]},
        "responses": {"output": [{"type": "message", "content": [{"type": "output_text", "text": JSON_SAYS}]}]},
        "messages": {"content": [{"type": "text", "text": JSON_SAYS}]},
        "gemini": _gemini_answer(JSON_SAYS, call=False)}[name]
    out = asyncio.run(guard.async_post_call_success_hook(pre(guard, call_type, request), None, whole))
    assert json.dumps(out) == json.dumps(whole).replace(json.dumps(JSON_SAYS), json.dumps(JSON_WANT))

    def piece(t):
        if name == "chat":
            return ModelResponseStream(choices=[{"index": 0, "delta": {"content": t}}])
        if name == "responses":
            return OutputTextDeltaEvent(type="response.output_text.delta", delta=t, item_id="m", output_index=0,
                                        content_index=0)
        e = {"candidates": [{"index": 0, "content": {"role": "model", "parts": [{"text": t}]}}]} if name == "gemini" \
            else {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": t}}
        return f"data: {json.dumps(e)}\n\n".encode()

    def text(c):
        if name == "chat":
            return c.choices[0].delta.content or ""
        if name == "responses":
            return c.delta
        e = json.loads(c[6:])
        return e["delta"]["text"] if name == "messages" else e["candidates"][0]["content"]["parts"][0]["text"]
    out = stream(guard, pre(guard, call_type, {**request, "stream": True}), [piece(t) for t in _split(JSON_SAYS, 7)])
    assert "".join(map(text, out)) == JSON_WANT


# --- conversations that the provider keeps ------------------------------------

BOB = "bob@example.com"


def _answer(guard, data, n, text, streamed):
    """Answer number ``n`` of the provider, and the text that the client gets."""
    from litellm.types.llms.openai import (
        OutputTextDeltaEvent,
        OutputTextDoneEvent,
        ResponseCompletedEvent,
        ResponsesAPIResponse,
    )
    whole = ResponsesAPIResponse(**{**_responses_answer(), "id": f"resp_{n}", "output": [
        {"type": "message", "id": "m", "role": "assistant", "status": "completed",
         "content": [{"type": "output_text", "text": text, "annotations": []}]}]})
    if not streamed:
        out = asyncio.run(guard.async_post_call_success_hook(data, None, whole))
        return out.output[0].content[0].text
    out = stream(guard, data, [
        *(OutputTextDeltaEvent(type="response.output_text.delta", delta=t, item_id="m", output_index=0,
                               content_index=0) for t in _split(text)),
        OutputTextDoneEvent(type="response.output_text.done", text=text, item_id="m", output_index=0,
                            content_index=0),
        ResponseCompletedEvent(type="response.completed", response=whole)])
    said = "".join(e.delta for e in out if e.type == "response.output_text.delta")
    assert out[-1].response.output[0].content[0].text == said
    return said


@pytest.mark.parametrize("streamed", [False, True], ids=["whole", "stream"])
def test_a_conversation_goes_on(guard, monkeypatch, streamed):
    """The proxy encrypts the id of an answer for the client. The guardrail
    gets the request before LiteLLM decrypts it."""
    from litellm.proxy.hooks.responses_id_security import ResponsesIDSecurity
    decrypt = ResponsesIDSecurity._decrypt_response_id
    assert list(inspect.signature(decrypt).parameters) == ["self", "response_id"]
    monkeypatch.setattr(ResponsesIDSecurity, "_decrypt_response_id",
                        lambda self, response_id: (response_id.replace("client", "resp"), "u", "t"))
    first = pre(guard, "aresponses", {"model": "m", "input": f"I am {BOB}."})
    assert first["input"] == "I am <EMAIL_1>."
    assert _answer(guard, first, 1, "Hello <EMAIL_1>.", streamed) == f"Hello {BOB}."
    second = pre(guard, "aresponses", {"model": "m", "input": f"Write to {EMAIL}.",
                                       "previous_response_id": "client_1"})
    assert second["input"] == "Write to <EMAIL_2>."
    assert "<EMAIL_1>. Later messages can have more of them." in second["instructions"]
    assert second["previous_response_id"] == "client_1"  # LiteLLM reads it itself
    assert _answer(guard, second, 2, "<EMAIL_1> to <EMAIL_2>", streamed) == f"{BOB} to {EMAIL}"
    # The first answer can be gone on from again.
    other = pre(guard, "aresponses", {"model": "m", "input": "Who am I?", "previous_response_id": "client_1"})
    assert "taintward" in json.dumps(other["litellm_metadata"])
    assert _answer(guard, other, 3, "You are <EMAIL_1>.", streamed) == f"You are {BOB}."


@pytest.mark.parametrize("streamed", [False, True], ids=["whole", "stream"])
def test_a_conversation_of_another_worker(guard, streamed):
    """This process does not know who <EMAIL_1> is, so nobody else gets the name."""
    data = pre(guard, "aresponses", {"model": "m", "input": f"Write to {EMAIL}.",
                                     "previous_response_id": "resp_of_another_worker"})
    name = data["input"].removeprefix("Write to ").removesuffix(".")
    assert name in data["instructions"] and int(name.strip("<>").removeprefix("EMAIL_")) > 100_000
    assert _answer(guard, data, 7, f"<EMAIL_1> to {name}", streamed) == f"<EMAIL_1> to {EMAIL}"
