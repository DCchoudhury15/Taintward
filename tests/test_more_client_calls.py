"""The calls protect_openai covers besides chat and responses: the beta
copies, the older completions API (whole and streamed), moderations,
decisions, responses compaction and input token counting."""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import json

import pytest
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from taintward.sdk import instrumentation as instr
from taintward.sdk.integrations import Ward
from taintward.sdk.integrations.llm_clients import protect_openai

pytestmark = pytest.mark.skipif(importlib.util.find_spec("openai") is None,
                                reason="openai not installed")

SSN = "234-12-1234"
ASK = f"my ssn is {SSN}"

CHAT = {"id": "c", "object": "chat.completion", "created": 1, "model": "m",
        "choices": [{"index": 0, "finish_reason": "stop",
                     "message": {"role": "assistant", "content": "got <SSN_1>"}}]}
COMPLETION = {"id": "t", "object": "text_completion", "created": 1, "model": "m",
              "choices": [{"index": 0, "text": " got <SSN_1>", "finish_reason": "stop",
                           "logprobs": None}]}
MODERATION = {"id": "mod", "model": "m", "results": [{"flagged": False, "categories": {},
                                                      "category_scores": {}}]}
COUNT = {"object": "response.input_tokens", "input_tokens": 9}
COMPACTED = {"id": "resp_c", "object": "response.compaction", "created_at": 1, "output": [
    {"id": "u", "type": "message", "role": "user", "status": "completed",
     "content": [{"type": "input_text", "text": "my ssn is <SSN_1>"}]},
    {"id": "s", "type": "compaction", "encrypted_content": "gAAAA-1"}],
    "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2,
              "input_tokens_details": {"cached_tokens": 0}, "output_tokens_details": {"reasoning_tokens": 0}}}


@pytest.fixture(autouse=True)
def _no_leftover_taint():
    yield
    instr._LOOSE_TAINT.set(None)


@pytest.fixture
def ward():
    provider = TracerProvider()
    yield Ward({}, tracer=provider.get_tracer("taintward"), llm_jurisdiction="us")
    provider.shutdown()


def _chunks(*texts, finish=True) -> bytes:
    out = b""
    for i, t in enumerate(texts):
        last = finish and i == len(texts) - 1
        chunk = {"id": "t", "object": "text_completion", "created": 1, "model": "m",
                 "choices": [{"index": 0, "text": t, "logprobs": None,
                              "finish_reason": "stop" if last else None}]}
        out += b"data: " + json.dumps(chunk).encode() + b"\n\n"
    return out + b"data: [DONE]\n\n"


def _client(sent: list, ward, stream_body: bytes = b"", is_async: bool = False):
    mod = importlib.import_module("openai")
    base = importlib.import_module("openai._base_client")
    httpx = getattr(base, "httpx2", None) or base.httpx

    def handler(request):
        path = request.url.path
        body = request.content.decode()
        sent.append((path, body))
        if '"stream": true' in body or '"stream":true' in body:
            return httpx.Response(200, headers={"content-type": "text/event-stream"},
                                  content=stream_body)
        if path.endswith("/completions") and "/chat/" not in path:
            return httpx.Response(200, json=COMPLETION)
        if path.endswith("/moderations"):
            return httpx.Response(200, json=MODERATION)
        if path.endswith("/input_tokens"):
            return httpx.Response(200, json=COUNT)
        if path.endswith("/compact"):
            return httpx.Response(200, json=COMPACTED)
        return httpx.Response(200, json=CHAT)

    if is_async:
        client = mod.AsyncOpenAI(api_key="test", base_url="http://fake.local/v1", max_retries=0,
                                 http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    else:
        client = mod.OpenAI(api_key="test", base_url="http://fake.local/v1", max_retries=0,
                            http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    return protect_openai(client, ward=ward)


def test_beta_chat_completions_are_redacted_and_restored(ward):
    sent: list = []
    out = _client(sent, ward).beta.chat.completions.create(
        model="m", messages=[{"role": "user", "content": ASK}])
    assert SSN not in sent[-1][1] and "<SSN_1>" in sent[-1][1]
    assert out.choices[0].message.content == f"got {SSN}"


def test_older_completions_are_redacted_and_restored(ward):
    sent: list = []
    out = _client(sent, ward).completions.create(model="m", prompt=ASK, suffix=f"({SSN})")
    path, body = sent[-1]
    assert path.endswith("/completions") and SSN not in body and "<SSN_1>" in body
    # No placeholder line is added: a completion continues the prompt as it is.
    assert json.loads(body)["prompt"] == "my ssn is <SSN_1>"
    assert out.choices[0].text == f" got {SSN}"


def test_older_completions_stream_is_restored_across_chunks(ward):
    sent: list = []
    client = _client(sent, ward, stream_body=_chunks(" got <SS", "N_1>", " ok"))
    texts = [c.choices[0].text for c in client.completions.create(model="m", prompt=ASK, stream=True)]
    assert SSN not in sent[-1][1]
    assert "".join(texts) == f" got {SSN} ok"
    assert not any("<SS" in t or "N_1>" in t for t in texts)


def test_older_completions_stream_without_a_finish_chunk_hands_out_the_held_end(ward):
    sent: list = []
    # "<SS" may be the start of a placeholder, so it is held back; with no
    # finish chunk it must still come out at the end, in one extra chunk.
    client = _client(sent, ward, stream_body=_chunks(" got <SS", finish=False))
    texts = [c.choices[0].text for c in client.completions.create(model="m", prompt=ASK, stream=True)]
    assert "".join(texts) == " got <SS" and len(texts) == 2


def test_moderations_decisions_and_token_counts_are_redacted(ward):
    sent: list = []
    client = _client(sent, ward)
    res = client.moderations.create(input=ASK)
    assert SSN not in sent[-1][1] and "<SSN_1>" in sent[-1][1]
    assert res.results[0].flagged is False  # the answer comes back as it is
    for call in (lambda: client.responses.input_tokens.count(model="m", input=ASK),
                 lambda: client.beta.responses.input_tokens.count(model="m", input=ASK),
                 lambda: client.decisions.create(model="m", input=ASK, questions=[])):
        before = len(sent)
        try:
            call()
        except Exception:  # noqa: BLE001 - only the request matters here
            pass
        assert len(sent) == before + 1
        body = sent[-1][1]
        assert SSN not in body and "<SSN_1>" in body
        # No placeholder line: the answer holds none of the text.
        assert "placeholder" not in body.lower()


def test_the_span_says_what_a_call_is_for():
    provider, exporter = TracerProvider(), InMemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    client = _client([], Ward({}, tracer=provider.get_tracer("taintward")))
    client.moderations.create(input=ASK)
    client.responses.input_tokens.count(model="m", input=ASK)
    client.chat.completions.create(model="m", messages=[{"role": "user", "content": ASK}])
    assert [(s.name, s.attributes["gen_ai.operation.name"]) for s in exporter.get_finished_spans()] == [
        ("moderation", "moderation"), ("count_tokens m", "count_tokens"), ("chat m", "chat")]


@pytest.mark.parametrize("beta", [False, True])
@pytest.mark.parametrize("is_async", [False, True])
def test_a_compaction_is_redacted_and_restored(ward, is_async, beta):
    """The answer has all messages of the user in it, and a summary that the
    model wrote: it is told to keep the placeholders there."""
    sent: list = []
    client = _client(sent, ward, is_async=is_async)
    call = (client.beta if beta else client).responses.compact(model="m", input=ASK, instructions="Be short")
    if is_async:
        async def wait():
            return await call
        call = asyncio.run(wait())
    body = json.loads(sent[-1][1])
    assert body["input"] == "my ssn is <SSN_1>"
    assert body["instructions"].startswith("Be short\n\n") and "placeholders: <SSN_1>." in body["instructions"]
    message, summary = call.output
    assert message.content[0].text == ASK
    assert summary.encrypted_content == "gAAAA-1"


@pytest.mark.parametrize("is_async", [False, True])
def test_new_metadata_of_a_stored_answer_is_masked(ward, is_async):
    sent: list = []
    call = _client(sent, ward, is_async=is_async).chat.completions.update("c1", metadata={"customer": ASK, "plan": "pro"})
    if is_async:
        async def wait():
            return await call
        asyncio.run(wait())
    assert sent[-1][0].endswith("/chat/completions/c1")
    assert json.loads(sent[-1][1]) == {"metadata": {"customer": "my ssn is [PII]", "plan": "pro"}}


def test_the_questions_of_decisions_are_redacted_too(ward):
    sent: list = []
    questions = [{"type": "predicate", "instructions": f"Is the SSN {SSN} on the list?"}]
    try:
        _client(sent, ward).decisions.create(model="m", input="hello", questions=questions)
    except Exception:  # noqa: BLE001 - only the request matters here
        pass
    assert SSN not in sent[-1][1]
    assert json.loads(sent[-1][1])["questions"][0]["type"] == "predicate"


def test_async_clients_are_covered_too(ward):
    sent: list = []

    async def run():
        client = _client(sent, ward, is_async=True)
        done = await client.completions.create(model="m", prompt=ASK)
        await client.moderations.create(input=ASK)
        chat = await client.beta.chat.completions.create(
            model="m", messages=[{"role": "user", "content": ASK}])
        return done, chat

    done, chat = asyncio.run(run())
    assert all(SSN not in body for _, body in sent) and len(sent) == 3
    assert done.choices[0].text == f" got {SSN}"
    assert chat.choices[0].message.content == f"got {SSN}"


def test_copies_of_the_client_cover_the_new_calls(ward):
    sent: list = []
    copy = _client(sent, ward).with_options(timeout=5)
    copy.completions.create(model="m", prompt=ASK)
    copy.moderations.create(input=ASK)
    assert len(sent) == 2 and all(SSN not in body for _, body in sent)


def test_older_completions_stream_hands_out_held_text_on_the_finish_chunk(ward):
    sent: list = []
    client = _client(sent, ward, stream_body=_chunks(" got <SS", "N", finish=True))
    texts = [c.choices[0].text for c in client.completions.create(model="m", prompt=ASK, stream=True)]
    # "<SSN" is held until the finish chunk, which then carries it: no extra chunk.
    assert texts == [" got ", "<SSN"]
