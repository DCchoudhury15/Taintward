"""Every way a request leaves a protected OpenAI / Anthropic client.

``protect_openai`` / ``protect_anthropic`` patched ``create`` on one client
object. These paths went around it and sent everything raw (mocked HTTP, no
API keys):

* a copy made with ``client.with_options(...)`` or ``client.copy()``,
* Anthropic's ``client.beta.messages`` (create, stream, count_tokens),
* ``client.messages.count_tokens``,
* request fields outside the conversation: ``prediction``, ``metadata``,
  ``user``, the variables of a stored ``prompt``.
"""

from __future__ import annotations

import importlib
import importlib.util
import json
import logging
import re

import pytest
from opentelemetry.sdk.trace import TracerProvider

from taintward.sdk import instrumentation as instr
from taintward.sdk.integrations import Ward
from taintward.sdk.integrations.llm_clients import protect_anthropic, protect_openai

SSN = "234-12-1234"
EMAIL = "jo.fox@example.com"
ASK = [{"role": "user", "content": f"my ssn is {SSN}"}]

CHAT = {"id": "c", "object": "chat.completion", "created": 1, "model": "m",
        "choices": [{"index": 0, "finish_reason": "stop",
                     "message": {"role": "assistant", "content": "got <SSN_1>"}}]}
MESSAGE = {"id": "m", "type": "message", "role": "assistant", "model": "m",
           "content": [{"type": "text", "text": "got <SSN_1>"}], "stop_reason": "end_turn",
           "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}}
RESPONSE = {"id": "r", "object": "response", "created_at": 1, "model": "m", "status": "completed",
            "output": [{"id": "o", "type": "message", "role": "assistant", "status": "completed",
                        "content": [{"type": "output_text", "text": "ok", "annotations": []}]}],
            "parallel_tool_calls": True, "tool_choice": "auto", "tools": []}
FILE = {"id": "file-1", "object": "file", "bytes": 1, "created_at": 1, "filename": "b.jsonl",
        "purpose": "batch", "status": "processed"}


def _has(mod: str) -> bool:
    return importlib.util.find_spec(mod) is not None


needs_openai = pytest.mark.skipif(not _has("openai"), reason="openai not installed")
needs_anthropic = pytest.mark.skipif(not _has("anthropic"), reason="anthropic not installed")


@pytest.fixture(autouse=True)
def _no_leftover_taint():
    yield
    instr._LOOSE_TAINT.set(None)


@pytest.fixture
def ward():
    provider = TracerProvider()
    yield Ward({}, tracer=provider.get_tracer("taintward"), llm_jurisdiction="us")
    provider.shutdown()


def _client(sdk: str, sent: list, ward):
    """A protected client whose requests land in ``sent`` as (path, body)."""
    mod = importlib.import_module(sdk)
    base = importlib.import_module(f"{sdk}._base_client")
    httpx = getattr(base, "httpx2", None) or base.httpx

    def handler(request):
        path = request.url.path
        sent.append((path, request.content.decode()))
        if path.endswith("count_tokens"):
            return httpx.Response(200, json={"input_tokens": 7})
        if path.endswith("/files"):
            return httpx.Response(200, json=FILE)
        if path.endswith("/responses"):
            return httpx.Response(200, json=RESPONSE)
        return httpx.Response(200, json=CHAT if sdk == "openai" else MESSAGE)

    if sdk == "openai":
        client = mod.OpenAI(api_key="test", base_url="http://fake.local/v1", max_retries=0,
                            http_client=httpx.Client(transport=httpx.MockTransport(handler)))
        return protect_openai(client, ward=ward)
    client = mod.Anthropic(api_key="test", base_url="http://fake.local", max_retries=0,
                           http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    return protect_anthropic(client, ward=ward)


def _last(sent) -> str:
    return sent[-1][1]


# --- copies of the client ------------------------------------------------------

@needs_openai
def test_openai_with_options_copy_is_protected(ward):
    sent: list = []
    client = _client("openai", sent, ward)
    for derived in (client.with_options(timeout=5), client.copy(), client.copy().with_options(max_retries=0)):
        out = derived.chat.completions.create(model="m", messages=ASK)
        assert SSN not in _last(sent) and "<SSN_1>" in _last(sent)
        assert out.choices[0].message.content == f"got {SSN}"      # and restored


@needs_anthropic
def test_anthropic_with_options_copy_is_protected(ward):
    sent: list = []
    client = _client("anthropic", sent, ward)
    for derived in (client.with_options(timeout=5), client.copy()):
        out = derived.messages.create(model="m", max_tokens=8, messages=ASK)
        assert SSN not in _last(sent) and "<SSN_1>" in _last(sent)
        assert out.content[0].text == f"got {SSN}"


# --- Anthropic: the beta namespace and token counting ------------------------------

@needs_anthropic
def test_anthropic_beta_messages_create_is_protected(ward):
    sent: list = []
    client = _client("anthropic", sent, ward)
    out = client.beta.messages.create(model="m", max_tokens=8, messages=ASK)
    assert SSN not in _last(sent) and "<SSN_1>" in _last(sent)
    assert out.content[0].text == f"got {SSN}"
    # a copy of the client: its beta namespace too
    client.with_options(timeout=5).beta.messages.create(model="m", max_tokens=8, messages=ASK)
    assert SSN not in _last(sent)


@needs_anthropic
def test_anthropic_beta_stream_request_is_redacted(ward):
    sent: list = []
    client = _client("anthropic", sent, ward)
    try:
        with client.beta.messages.stream(model="m", max_tokens=8, messages=ASK):
            pass
    except Exception:  # noqa: BLE001 - the fake answer is not a stream; the request is what counts
        pass
    assert sent and SSN not in _last(sent) and "<SSN_1>" in _last(sent)


@needs_anthropic
@pytest.mark.parametrize("beta", [False, True])
def test_anthropic_count_tokens_is_redacted(ward, beta):
    sent: list = []
    client = _client("anthropic", sent, ward)
    messages = client.beta.messages if beta else client.messages
    out = messages.count_tokens(model="m", messages=ASK, system=f"the user's mail is {EMAIL}")
    assert out.input_tokens == 7
    path, body = sent[-1]
    assert path.endswith("count_tokens")
    assert SSN not in body and EMAIL not in body and "<SSN_1>" in body
    # no placeholder instruction is added to a count
    assert "replaced by placeholders" not in body


@needs_anthropic
def test_anthropic_batch_is_sent_with_masks_and_warns_once(ward, caplog):
    """A batch answer comes back in another call, so placeholders could not
    be put back: the requests get one-way masks. They used to go out raw."""
    sent: list = []
    client = _client("anthropic", sent, ward)
    requests = [
        {"custom_id": "a1", "params": {"model": "m", "max_tokens": 8, "messages": ASK,
                                       "system": f"mail {EMAIL}", "metadata": {"user_id": EMAIL}}},
        {"custom_id": "a2", "params": {"model": "m", "max_tokens": 8,
                                       "messages": [{"role": "user", "content": "hello"}]}},
    ]
    with caplog.at_level(logging.WARNING, logger="taintward.sdk"):
        for _ in range(2):
            try:
                client.messages.batches.create(requests=requests)
            except Exception:  # noqa: BLE001 - the fake answer is not a batch
                pass
    path, text = sent[-1]
    assert path.endswith("/batches")
    assert SSN not in text and EMAIL not in text
    body = json.loads(text)["requests"]
    assert body[0]["custom_id"] == "a1"
    assert body[0]["params"]["messages"][0]["content"] == "my ssn is [PII]"
    assert body[0]["params"]["system"] == "mail [PII]"
    assert body[0]["params"]["metadata"] == {"user_id": "[PII]"}
    assert body[1]["params"]["messages"][0]["content"] == "hello"
    assert caplog.text.count("messages.batches requests are sent with one-way masks") == 1
    # the caller's own list is not changed
    assert requests[0]["params"]["messages"][0]["content"] == f"my ssn is {SSN}"


# --- request fields outside the conversation ------------------------------------------

@needs_openai
def test_openai_chat_prediction_user_and_metadata_are_redacted(ward):
    sent: list = []
    client = _client("openai", sent, ward)
    client.chat.completions.create(
        model="m", messages=[{"role": "user", "content": "hi"}],
        prediction={"type": "content", "content": f"ssn {SSN}"},
        user=EMAIL, metadata={"name": "Alice Lee", "id": SSN, "plan": "pro"})
    body = json.loads(_last(sent))
    assert body["prediction"] == {"type": "content", "content": "ssn <SSN_1>"}
    assert body["user"] == "<EMAIL_1>"
    # "name" and "id" are fields of the application's record here, not protocol
    assert body["metadata"] == {"name": "<PERSON_1>", "id": "<SSN_1>", "plan": "pro"}
    assert SSN not in _last(sent) and EMAIL not in _last(sent) and "Alice Lee" not in _last(sent)


@needs_openai
def test_an_opaque_user_id_is_left_alone(ward):
    sent: list = []
    client = _client("openai", sent, ward)
    client.chat.completions.create(model="m", messages=[{"role": "user", "content": "hi"}],
                                   user="u_8841", safety_identifier="acct-77")
    body = json.loads(_last(sent))
    assert body["user"] == "u_8841" and body["safety_identifier"] == "acct-77"


@needs_openai
@pytest.mark.parametrize("given", [{"prompt_cache_key": f"{EMAIL}/chat"},
                                   {"extra_body": {"prompt_cache_key": f"{EMAIL}/chat"}}])
@pytest.mark.parametrize("api", ["chat", "responses"])
def test_the_key_of_the_prompt_cache_is_redacted(ward, api, given):
    sent: list = []
    client = _client("openai", sent, ward)
    if api == "chat":
        client.chat.completions.create(model="m", messages=[{"role": "user", "content": "hi"}], **given)
    else:
        client.responses.create(model="m", input="hi", **given)
    assert json.loads(_last(sent))["prompt_cache_key"] == "<EMAIL_1>/chat"


@needs_openai
def test_openai_responses_prompt_variables_are_redacted(ward):
    sent: list = []
    client = _client("openai", sent, ward)
    client.responses.create(model="m", input="hi", user=EMAIL, prompt={
        "id": "pmpt_1", "version": "2", "variables": {"name": "Alice Lee", "id": SSN}})
    body = json.loads(_last(sent))
    assert body["prompt"]["id"] == "pmpt_1" and body["prompt"]["version"] == "2"
    assert body["prompt"]["variables"] == {"name": "<PERSON_1>", "id": "<SSN_1>"}
    assert body["user"] == "<EMAIL_1>"


@needs_anthropic
def test_anthropic_metadata_user_id_is_redacted(ward):
    sent: list = []
    client = _client("anthropic", sent, ward)
    client.messages.create(model="m", max_tokens=8, messages=[{"role": "user", "content": "hi"}],
                           metadata={"user_id": EMAIL})
    assert json.loads(_last(sent))["metadata"] == {"user_id": "<EMAIL_1>"}
    client.messages.create(model="m", max_tokens=8, messages=[{"role": "user", "content": "hi"}],
                           metadata={"user_id": "u_8841"})
    assert json.loads(_last(sent))["metadata"] == {"user_id": "u_8841"}


# --- a tool result given as a list of records ---------------------------------------

def test_list_of_records_is_data_and_protocol_parts_stay_valid():
    """In [{"name": ..., "id": ...}] under "content" the keys are the
    application's, not protocol: both values were sent raw."""
    from taintward.sdk.destinations import DEST_LLM
    from taintward.sdk.integrations._payload import redact_structure
    from taintward.sdk.placeholders import PlaceholderMap

    pmap = PlaceholderMap()
    msg = {"role": "tool", "tool_call_id": "t1",
           "content": [{"name": "Alice Lee", "id": SSN, "status": "active"}]}
    out = redact_structure(msg, DEST_LLM, pmap)
    assert out["tool_call_id"] == "t1" and out["role"] == "tool"
    assert out["content"] == [{"name": "<PERSON_1>", "id": "<SSN_1>", "status": "active"}]

    # protocol parts in the same place are left valid: type, ids and image data stay
    parts = {"role": "user", "content": [
        {"type": "text", "text": f"ssn {SSN}"},
        {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}},
        # a protocol id is never rewritten, whatever it looks like: the
        # request would no longer match its tool call
        {"type": "tool_result", "tool_use_id": SSN, "content": "ok"}]}
    out = redact_structure(parts, DEST_LLM, pmap)
    assert out["content"][0] == {"type": "text", "text": "ssn <SSN_1>"}
    assert out["content"][1] == parts["content"][1]
    assert out["content"][2] == parts["content"][2]
    # a list of messages (role, no type) is protocol too
    items = {"input": [{"role": "user", "content": f"ssn {SSN}", "name": "alice"}]}
    assert redact_structure(items, DEST_LLM, pmap) == {
        "input": [{"role": "user", "content": "ssn <SSN_1>", "name": "alice"}]}


@needs_openai
def test_openai_tool_message_with_a_list_of_records(ward):
    sent: list = []
    client = _client("openai", sent, ward)
    client.chat.completions.create(model="m", messages=[
        {"role": "user", "content": "look it up"},
        {"role": "tool", "tool_call_id": "t1", "content": [{"name": "Alice Lee", "id": SSN}]}])
    assert SSN not in _last(sent) and "Alice Lee" not in _last(sent)


# --- OpenAI batch files -------------------------------------------------------------

def _batch_lines(sent) -> list[dict]:
    """The JSONL lines of the last multipart upload."""
    path, text = sent[-1]
    assert path.endswith("/files")
    return [json.loads(line) for line in text.splitlines() if line.startswith('{"custom_id"')]


def _batch_file() -> bytes:
    lines = [
        {"custom_id": "c1", "method": "POST", "url": "/v1/chat/completions",
         "body": {"model": "m", "messages": ASK, "user": EMAIL,
                  "metadata": {"name": "Alice Lee", "plan": "pro"}}},
        {"custom_id": "r1", "method": "POST", "url": "/v1/responses",
         "body": {"model": "m", "input": f"mail {EMAIL}", "instructions": "be short"}},
        {"custom_id": "e1", "method": "POST", "url": "/v1/embeddings",
         "body": {"model": "m", "input": [f"ssn {SSN}", "plain"]}},
    ]
    return "".join(json.dumps(x) + "\n" for x in lines).encode()


@needs_openai
def test_openai_batch_file_is_masked_in_every_file_form(ward, caplog, tmp_path):
    """An OpenAI batch is a JSONL file uploaded with files.create. It used to
    go to the provider raw. Its requests now get one-way masks, whatever
    form the file is given in."""
    import io

    data = _batch_file()
    path = tmp_path / "mine.jsonl"
    path.write_bytes(data)
    forms = {"bytes": data, "path": path, "open file": io.BytesIO(data),
             "tuple": ("t.jsonl", data, "application/jsonl"),
             "tuple of text": ("t.jsonl", data.decode())}
    sent: list = []
    client = _client("openai", sent, ward)
    with caplog.at_level(logging.WARNING, logger="taintward.sdk"):
        for form, file in forms.items():
            client.files.create(file=file, purpose="batch")
            assert SSN not in _last(sent) and EMAIL not in _last(sent), form
            chat, resp, emb = _batch_lines(sent)
            assert chat["custom_id"] == "c1" and chat["url"] == "/v1/chat/completions", form
            assert chat["body"]["model"] == "m"
            assert chat["body"]["messages"][0]["content"] == "my ssn is [PII]"
            assert chat["body"]["user"] == "[PII]"
            assert chat["body"]["metadata"] == {"name": "[PII]", "plan": "pro"}
            assert resp["body"]["input"] == "mail [PII]" and resp["body"]["instructions"] == "be short"
            assert emb["body"]["input"] == ["ssn [PII]", "plain"]
    assert 'filename="mine.jsonl"' in sent[1][1]  # a path keeps its own name
    assert caplog.text.count("OpenAI batch files are sent with one-way masks") == 1


@needs_openai
def test_openai_batch_file_with_half_an_emoji(ward):
    """JSON can carry half an emoji as an escape; it stays one."""
    line = {"custom_id": "c1", "method": "POST", "url": "/v1/chat/completions",
            "body": {"model": "m", "messages": [{"role": "user", "content": f"ssn {SSN} \ud83d café"}]}}
    sent: list = []
    _client("openai", sent, ward).files.create(file=(json.dumps(line) + "\n").encode(), purpose="batch")
    [got] = _batch_lines(sent)
    assert got["body"]["messages"][0]["content"] == "ssn [PII] \ud83d café"


@needs_openai
def test_openai_async_batch_file_is_masked(ward):
    import asyncio

    import httpx
    import openai

    sent: list = []

    def handler(request):
        sent.append((request.url.path, request.content.decode()))
        return httpx.Response(200, json=FILE)
    client = protect_openai(openai.AsyncOpenAI(
        api_key="test", base_url="http://fake.local/v1", max_retries=0,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler))), ward=ward)
    asyncio.run(client.files.create(file=_batch_file(), purpose="batch"))
    assert SSN not in _last(sent) and EMAIL not in _last(sent)
    assert _batch_lines(sent)[0]["body"]["messages"][0]["content"] == "my ssn is [PII]"


@needs_openai
def test_openai_file_for_another_purpose_is_passed_through(ward):
    sent: list = []
    client = _client("openai", sent, ward)
    client.files.create(file=("notes.txt", b"keep me as I am 234-12-1234"), purpose="assistants")
    assert "keep me as I am 234-12-1234" in _last(sent)


@needs_openai
@pytest.mark.parametrize("bad", [
    b'{"custom_id": "x", "method": "POST", "url": "/v1/new-thing", "body": {"input": "234-12-1234"}}\n',
    b'{"custom_id": "x", "url": "/v1/chat/completions", "body": {"messages": []}}\nnot json 234-12-1234\n',
    b'{"custom_id": "x", "url": "/v1/chat/completions"}\n',
    b"\xff\xfe 234-12-1234",
    pytest.param(b'{"a":' * 100_000, id="nested too deeply"),
])
def test_openai_batch_file_it_cannot_read_is_not_sent(ward, bad):
    from taintward.sdk.integrations.llm_clients import BatchFileError

    sent: list = []
    client = _client("openai", sent, ward)
    with pytest.raises(BatchFileError):
        client.files.create(file=bad, purpose="batch")
    assert sent == []


def test_record_with_its_own_role_or_type_is_data():
    """A row such as {"role": "manager", "name": ..., "id": ...} has a string
    role, so it was read as a protocol message and its name and id were sent
    raw. Only the roles and part types the protocols use mark a part."""
    from taintward.sdk.destinations import DEST_LLM
    from taintward.sdk.integrations._payload import redact_structure
    from taintward.sdk.placeholders import PlaceholderMap

    pmap = PlaceholderMap()
    msg = {"role": "tool", "tool_call_id": "t1", "content": [
        {"role": "manager", "name": "Alice Lee", "id": SSN},
        {"type": "customer", "name": "Alice Lee", "email": EMAIL},
        {"type": "text", "text": f"ssn {SSN}"}]}
    out = redact_structure(msg, DEST_LLM, pmap)
    assert SSN not in json.dumps(out) and "Alice Lee" not in json.dumps(out)
    assert EMAIL not in json.dumps(out)
    assert out["content"][0] == {"role": "manager", "name": "<PERSON_1>", "id": "<SSN_1>"}
    assert out["content"][1]["name"] == "<PERSON_1>" and out["content"][1]["type"] == "customer"
    assert out["content"][2] == {"type": "text", "text": "ssn <SSN_1>"}


# Text that only the provider can read. Detection finds something in about one
# of a hundred long ones by chance, and the provider refuses a changed one.
SEALED = f"gAAAAAB/{SSN}/Zk9Q=="


@needs_openai
def test_openai_encrypted_fields_go_back_as_they_came(ward):
    from taintward.sdk.redact import redact_payload
    assert redact_payload(SEALED, "llm") != SEALED
    sent: list = []
    client = _client("openai", sent, ward)
    client.responses.create(model="m", input=[
        *ASK,
        {"type": "reasoning", "id": "rs_1", "summary": [], "encrypted_content": SEALED},
        {"type": "compaction", "id": "c_1", "encrypted_content": SEALED},
        {"type": "program", "id": "p_1", "call_id": "c", "code": f"f('{SSN}')",
         "fingerprint": SEALED}])
    ask, reasoning, compaction, program = json.loads(_last(sent))["input"][-4:]
    assert SSN not in json.dumps(ask)
    assert reasoning["encrypted_content"] == compaction["encrypted_content"] == SEALED
    # Nobody here knows who <SSN_1> is in that summary: another number.
    assert program["fingerprint"] == SEALED and re.fullmatch(r"f\('<SSN_\d{6}>'\)", program["code"])
    # Gemini's OpenAI API signs its tool calls
    call = {"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{}"},
            "extra_content": {"google": {"thought_signature": SEALED}}}
    client.chat.completions.create(model="m", messages=[
        *ASK, {"role": "assistant", "tool_calls": [call]},
        {"role": "tool", "tool_call_id": "c1", "content": "ok"}])
    messages = json.loads(_last(sent))["messages"]
    assert [m["tool_calls"] for m in messages if "tool_calls" in m] == [[call]]


@needs_anthropic
def test_anthropic_encrypted_fields_go_back_as_they_came(ward):
    sent: list = []
    client = _client("anthropic", sent, ward)
    blocks = [
        {"type": "web_search_tool_result", "tool_use_id": "s1", "content": [
            {"type": "web_search_result", "url": "https://ok.example/", "title": f"about {SSN}",
             "encrypted_content": SEALED}]},
        {"type": "advisor_tool_result", "tool_use_id": "s3", "content": {
            "type": "advisor_redacted_result", "encrypted_content": SEALED}},
        {"type": "code_execution_tool_result", "tool_use_id": "s2", "content": {
            "type": "encrypted_code_execution_result", "encrypted_stdout": SEALED,
            "stderr": f"no row {SSN}", "return_code": 1, "content": []}},
        {"type": "text", "text": "found", "citations": [
            {"type": "web_search_result_location", "url": "https://ok.example/", "title": None,
             "cited_text": f"it is {SSN}", "encrypted_index": SEALED}]}]
    client.messages.create(model="m", max_tokens=9, messages=[
        *ASK, {"role": "assistant", "content": blocks}, *ASK])
    text = _last(sent)
    search, advisor, code, answer = json.loads(text)["messages"][1]["content"]
    assert search["content"][0]["encrypted_content"] == SEALED
    assert advisor["content"]["encrypted_content"] == SEALED
    assert code["content"]["encrypted_stdout"] == SEALED
    assert answer["citations"][0]["encrypted_index"] == SEALED
    assert text.replace(SEALED, "").count(SSN) == 0  # the readable fields are redacted


def test_an_encrypted_field_in_tool_data_is_data():
    from taintward.sdk.integrations._payload import redact_structure
    from taintward.sdk.placeholders import PlaceholderMap

    fields = {"encrypted_content": SSN, "thought_signature": SSN, "encrypted_stdout": SSN}
    out = redact_structure([
        {"type": "tool_use", "id": "t1", "name": "f", "input": fields},
        {"type": "tool_use", "id": "t2", "name": "f",
         "input": {"type": "web_search_result", "encrypted_content": SSN}},
        {"type": "tool_result", "tool_use_id": "t1", "content": [
            fields, {"type": "program", "name": SSN, "id": SSN}]},
        {"type": "tool_result", "tool_use_id": "t2", "content": {"type": "row", **fields}},
        {"encrypted_content": [SSN]}], "llm", PlaceholderMap())
    assert SSN not in json.dumps(out)


def test_part_lists_are_the_same_in_python_and_typescript():
    import pathlib
    import re

    from taintward.sdk.integrations._payload import PART_ROLES, PART_TYPES

    ts = (pathlib.Path(__file__).parent.parent / "packages/taintward-js/src/structure.ts").read_text()
    for name, values in (("PART_ROLES", PART_ROLES), ("PART_TYPES", PART_TYPES)):
        body = re.search(rf"const {name} = new Set\(\[(.*?)\]\);", ts, re.S)
        assert body, name
        assert set(re.findall(r'"([^"]+)"', body.group(1))) == set(values), name


# --- raw responses ------------------------------------------------------------------

@needs_openai
def test_openai_raw_response_parse_is_restored(ward):
    """with_raw_response / with_streaming_response gave back the answer with
    the placeholders in it: only the request was protected."""
    sent: list = []
    client = _client("openai", sent, ward)
    raw = client.chat.completions.with_raw_response.create(model="m", messages=ASK)
    assert SSN not in _last(sent)
    assert raw.parse().choices[0].message.content == f"got {SSN}"
    with client.chat.completions.with_streaming_response.create(model="m", messages=ASK) as r:
        assert r.parse().choices[0].message.content == f"got {SSN}"


@needs_anthropic
def test_anthropic_raw_response_parse_is_restored(ward):
    sent: list = []
    client = _client("anthropic", sent, ward)
    raw = client.messages.with_raw_response.create(model="m", max_tokens=8, messages=ASK)
    assert SSN not in _last(sent)
    assert raw.parse().content[0].text == f"got {SSN}"


@needs_openai
def test_openai_async_raw_response_parse_is_restored(ward):
    import asyncio

    import httpx
    import openai

    sent: list = []

    def handler(request):
        sent.append((request.url.path, request.content.decode()))
        return httpx.Response(200, json=CHAT)
    client = protect_openai(openai.AsyncOpenAI(
        api_key="test", base_url="http://fake.local/v1", max_retries=0,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler))), ward=ward)

    async def run():
        raw = await client.chat.completions.with_raw_response.create(model="m", messages=ASK)
        legacy = raw.parse()
        async with client.chat.completions.with_streaming_response.create(
                model="m", messages=ASK) as r:
            streamed = await r.parse()
        return legacy, streamed
    legacy, streamed = asyncio.run(run())
    assert SSN not in _last(sent)
    assert legacy.choices[0].message.content == f"got {SSN}"
    assert streamed.choices[0].message.content == f"got {SSN}"


@needs_openai
def test_openai_batch_upload_in_parts_is_refused(ward):
    """client.uploads sends each part as it is made, so a batch file there
    cannot be masked as a whole: it is refused before anything is sent."""
    from taintward.sdk.integrations.llm_clients import BatchFileError

    sent: list = []
    client = _client("openai", sent, ward)
    with pytest.raises(BatchFileError, match="files.create"):
        client.uploads.create(bytes=10, filename="b.jsonl", mime_type="application/jsonl",
                              purpose="batch")
    assert sent == []
    # other purposes are not touched
    try:
        client.uploads.create(bytes=10, filename="a.pdf", mime_type="application/pdf",
                              purpose="assistants")
    except Exception:  # noqa: BLE001 - the fake answer is not an upload
        pass
    assert sent and sent[-1][0].endswith("/uploads")
