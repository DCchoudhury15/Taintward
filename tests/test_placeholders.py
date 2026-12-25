"""Consistent placeholders for the LLM, and restore on the way back.

Offline: fake LangChain models and httpx.MockTransport for the OpenAI and
Anthropic SDKs. The checks:

  * the request to the provider never holds the raw values, it holds
    <PERSON_1>, <SSN_1>, <AWS_KEY_1>, ...
  * the model's answer is returned to the caller with the real values,
  * an internal tool called with <SSN_1> gets the reversible token of the real
    SSN, an external tool gets a mask (or the real value for an allow-listed
    argument), never the raw value otherwise,
  * placeholders are stable across turns of one run, and runs do not share
    maps.
"""

from __future__ import annotations

import asyncio
import contextvars
import importlib.util
import json
import random
import re
import threading
import time

import pytest
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from taintward.core.doe import Sensitivity
from taintward.sdk import placeholders as ph
from taintward.sdk.destinations import DEST_EXTERNAL, DEST_INTERNAL, DEST_LLM, DEST_LOG
from taintward.sdk.integrations import Ward
from taintward.sdk.placeholders import PlaceholderMap
from taintward.sdk.redact import get_redactor, redact_payload
from taintward.sdk.vault import MemoryVault, VaultError

SSN = "234-12-1234"
AWS = "AKIAIOSFODNN7EXAMPLE"
NAME = "Alice Lee"
EMAIL = "alice.lee@example.com"
RAW = (SSN, AWS, NAME, EMAIL)
PROMPT = f"Write to {NAME} ({EMAIL}) about her tax form. Her ssn is {SSN}, key {AWS}."


def _has(mod: str) -> bool:
    return importlib.util.find_spec(mod) is not None


needs_langchain = pytest.mark.skipif(
    not (_has("langchain_core") and _has("langgraph")), reason="langchain not installed")
needs_agents = pytest.mark.skipif(not _has("agents"), reason="openai-agents not installed")
needs_openai = pytest.mark.skipif(
    not (_has("openai") and _has("httpx")), reason="openai not installed")
needs_anthropic = pytest.mark.skipif(
    not (_has("anthropic") and _has("httpx")), reason="anthropic not installed")


@pytest.fixture
def otel():
    provider = TracerProvider(resource=Resource.create({"service.name": "test"}))
    exporter = InMemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    yield provider.get_tracer("taintward"), exporter
    provider.shutdown()


@pytest.fixture
def ward(otel):
    tracer, _ = otel
    return Ward({
        "lookup": "internal",
        "store": "internal",
        "send_email": {"destination": "external", "allow": ["to"]},
        "audit_log": "log",
    }, tracer=tracer)


def _no_raw(blob, raws=RAW):
    text = blob if isinstance(blob, str) else json.dumps(blob, default=str)
    for raw in raws:
        assert raw not in text, f"raw value {raw!r} leaked"


def _no_raw_in_spans(exporter, raws=RAW):
    for s in exporter.get_finished_spans():
        _no_raw(json.dumps(dict(s.attributes or {}), default=str), raws)


def _reverse(token: str) -> str | None:
    return get_redactor().reverse(token)


# ---------------------------------------------------------------------------
# The map itself
# ---------------------------------------------------------------------------


class TestPlaceholderMap:
    def test_stable_typed_numbered(self):
        m = PlaceholderMap()
        assert m.placeholder_for(NAME, "PERSON") == "<PERSON_1>"
        assert m.placeholder_for(SSN, "US_SSN") == "<SSN_1>"
        assert m.placeholder_for("Bob Stone", "PERSON") == "<PERSON_2>"
        assert m.placeholder_for(NAME, "PERSON") == "<PERSON_1>"  # same value, same placeholder
        assert m.placeholder_for(AWS, "AWS_ACCESS_KEY", Sensitivity.SECRET) == "<AWS_KEY_1>"
        assert m.placeholder_for("a@b.org", "EMAIL_ADDRESS") == "<EMAIL_1>"
        assert m.placeholder_for("x", "SOME NEW-TYPE") == "<SOME_NEW_TYPE_1>"
        assert m.placeholder_for("y", None, Sensitivity.SECRET) == "<SECRET_1>"
        assert len(m) == 7
        assert NAME not in repr(m)

    def test_restore_text_variants(self):
        m = PlaceholderMap()
        m.placeholder_for(NAME, "PERSON")
        m.placeholder_for(SSN, "US_SSN")
        out = m.restore_text("Dear <PERSON_1>, < SSN_1 > / <person_1> / &lt;SSN_1&gt;")
        assert out == f"Dear {NAME}, {SSN} / {NAME} / {SSN}"

    def test_invented_placeholders_are_left_alone(self):
        m = PlaceholderMap()
        m.placeholder_for(NAME, "PERSON")
        text = "<PERSON_2> and <SSN_1> and <b>bold</b> and a < b > c"
        assert m.restore_text(text) == text
        assert m.lookup("<PERSON_9>") is None
        assert "<PERSON_1>" in m and "<PERSON_2>" not in m

    def test_restore_inside_json_keeps_it_valid(self):
        m = PlaceholderMap()
        tricky = 'O"Brien \\ Sr'
        m.placeholder_for(tricky, "PERSON")
        args = json.dumps({"name": "<PERSON_1>", "n": 3, "tags": ["<PERSON_1>", "<X_1>"]})
        out = json.loads(m.restore_text(args))
        assert out == {"name": tricky, "n": 3, "tags": [tricky, "<X_1>"]}

    def test_restore_structures_and_inplace(self):
        m = PlaceholderMap()
        m.placeholder_for(SSN, "US_SSN")
        assert m.restore({"a": ["<SSN_1>", ("<SSN_1>",)], "b": 1}) == \
            {"a": [SSN, (SSN,)], "b": 1}
        obj = {"choices": [{"message": {"content": "ssn <SSN_1>"}}]}
        assert m.restore_inplace(obj) is obj
        assert obj["choices"][0]["message"]["content"] == f"ssn {SSN}"

    def test_find_known_matches_whole_values(self):
        m = PlaceholderMap()
        m.placeholder_for("Zork Quux", "PERSON")
        spans = m.find_known("hi Zork Quux, not zork Quux or Zork Quu")
        assert [(s.start, s.end, s.entity_type) for s in spans] == [(3, 12, "PERSON")]

    @pytest.mark.parametrize("value, kind, text, want", [
        ("Zork Quux", "PERSON", "Zork Quuxs Auto, die Zork Quuxes", "<PERSON_1>s Auto, die <PERSON_1>es"),
        ("Quux", "PERSON", "Quuxs Auto", "<PERSON_1>s Auto"),
        ("zork@quux.example", "EMAIL_ADDRESS", "to zork@quux.example2 or zork@quux.exampleX2", "to <EMAIL_1>2 or <EMAIL_1>X2"),
        (SSN, "US_SSN", f"{SSN}x", "<SSN_1>x"),
        ("zork-17", "GENERIC_API_KEY", "zork-17b", "<API_KEY_1>b"),
        ("Zork Quux", "PERSON", "HelloZork Quux", "Hello<PERSON_1>"),
        (SSN, "US_SSN", f"SSN{SSN}, x{SSN}y", "SSN<SSN_1>, x<SSN_1>y"),
        ("7-zork", "GENERIC_API_KEY", "a7-zork7-zork", "a<API_KEY_1><API_KEY_1>"),
        # Another word, or another number.
        ("Quux", "PERSON", "Quuxes, Quuxsa, Quux2, aQuux, aQuuxs", None),
        ("quux", "PERSON", "quuxs", None),
        ("Quux", "ORGANIZATION", "Quuxs", None),
        ("zork-17", "GENERIC_API_KEY", "zork-175", None),
        ("7-zork", "GENERIC_API_KEY", "17-zork", None),
        ("z-17", "GENERIC_API_KEY", "z-17b, az-17", None),
    ])
    def test_a_known_value_next_to_letters(self, value, kind, text, want):
        # "<PERSON_1>s Auto" is how a model writes it in German. The next
        # request had the name in it again, and nothing found it there.
        m = PlaceholderMap()
        m.placeholder_for(value, kind)
        out = redact_payload(text, DEST_LLM, placeholders=m)
        assert out == (text if want is None else want)
        assert m.restore_text(out) == text

    @pytest.mark.parametrize("text", ["<PERSON_1>s Auto", "Hello<PERSON_1>"])
    def test_next_to_letters_a_signed_text_keeps_its_placeholder(self, text):
        # Detection can find a longer name there. The text would not go back
        # the way it was signed.
        m = PlaceholderMap()
        m.placeholder_for("Zork Quux", "PERSON")
        assert m.restore_exact(text) == text
        assert m.restore_exact(f"{text} <PERSON_1>") == f"{text} Zork Quux"

    def test_a_longer_address_is_another_value(self):
        m = PlaceholderMap()
        m.placeholder_for("zork@example.com", "EMAIL_ADDRESS")
        assert redact_payload("mail zork@example.community", DEST_LLM, placeholders=m) == "mail <EMAIL_2>"

    def test_find_known_is_the_same_as_one_pattern_of_all_values(self):
        # From the left, the longest value where several start. Whole words, but
        # for one with a space or a dash in it (see the test above).
        rng = random.Random(7)

        def pattern(value):
            if len(value) < 6 or not re.search(r"[- ]", value):
                return rf"(?<![0-9A-Za-z]){re.escape(value)}(?![0-9A-Za-z])"
            return ("(?<![0-9])" if value[0] == "7" else "") + re.escape(value) + ("(?![0-9])" if value[-1] == "7" else "")

        def word(longest):
            return "".join(rng.choices("ab7- é", k=rng.randint(1, longest)))

        found = 0
        for _ in range(3000):
            m, values = PlaceholderMap(), [word(7) for _ in range(rng.randint(0, 8))]
            for v in values:
                m.placeholder_for(v, "PERSON")
            text = "".join(rng.choice([*values, word(3)]) for _ in range(rng.randint(0, 8)))
            known = sorted((v for v in values if len(v) >= 3), key=len, reverse=True)
            alt = "|".join(map(pattern, known)) or "(?!)"
            want = [x.span() for x in re.finditer(alt, text)]
            assert [(s.start, s.end) for s in m.find_known(text)] == want, (values, text)
            found += len(want)
        assert found > 1000

    def test_a_growing_map_does_not_slow_down_the_next_string(self):
        # Every new value made the next string build a pattern of all known
        # values again: 1,000 rows took 12 s, 2,000 rows four times that.
        m = PlaceholderMap()
        t0 = time.perf_counter()
        for i in range(3000):
            m.placeholder_for(f"user{i}@example.com", "EMAIL_ADDRESS")
            assert len(m.find_known(f"mail user{i}@example.com or user{i}@example.org")) == 1
        assert time.perf_counter() - t0 < 5  # about 0.02 s

    def test_clear(self):
        m = PlaceholderMap()
        m.placeholder_for(SSN, "US_SSN")
        m.clear()
        assert len(m) == 0 and m.restore_text("<SSN_1>") == "<SSN_1>"


class TestRedactWithPlaceholders:
    def test_llm_gets_placeholders_other_sinks_unchanged(self):
        m = PlaceholderMap()
        text = f"ssn {SSN} key {AWS}"
        to_llm = redact_payload(text, DEST_LLM, placeholders=m)
        assert to_llm == "ssn <SSN_1> key <AWS_KEY_1>"
        assert redact_payload(text, DEST_EXTERNAL, placeholders=m) == "ssn [PII] key [SECRET]"
        assert redact_payload(text, DEST_LOG, placeholders=m) == "ssn [PII] key [SECRET]"
        token = redact_payload(SSN, DEST_INTERNAL, placeholders=m)
        assert token != SSN and _reverse(token) == SSN
        # without a map: the old masks
        assert redact_payload(text, DEST_LLM) == "ssn [PII] key [SECRET]"

    def test_known_values_are_redacted_even_when_not_detected(self):
        m = PlaceholderMap()
        m.placeholder_for("zork quux", "PERSON")  # lowercase: NER does not find it
        assert redact_payload("call zork quux", DEST_EXTERNAL) == "call zork quux"
        assert redact_payload("call zork quux", DEST_EXTERNAL, placeholders=m) == "call [PII]"
        assert redact_payload("call zork quux", DEST_LLM, placeholders=m) == "call <PERSON_1>"

    def test_overlap_prefers_secret(self):
        m = PlaceholderMap()  # the AWS key is also tagged ORGANIZATION by NER
        assert redact_payload(f"key {AWS}", DEST_LLM, placeholders=m) == "key <AWS_KEY_1>"


class TestScope:
    def test_scope_is_per_run_and_cleared(self):
        with ph.scope() as a:
            a.placeholder_for(NAME, "PERSON")
            assert ph.current() is a
            with ph.scope() as b:
                assert ph.current() is b and len(b) == 0
            assert ph.current() is a
        assert ph.current() is None
        assert len(a) == 0  # cleared at the end of the run

    def test_copied_context_and_threads_share_the_run_map(self):
        with ph.scope() as m:
            seen = []

            def work():
                seen.append(ph.current())
                ph.current().placeholder_for(SSN, "US_SSN")

            contextvars.copy_context().run(work)
            ctx = contextvars.copy_context()
            t = threading.Thread(target=ctx.run, args=(work,))
            t.start()
            t.join()
            assert seen == [m, m]
            assert m.lookup("<SSN_1>") == SSN and len(m) == 1

    def test_ward_run_installs_and_clears_a_map(self, ward):
        assert ward.placeholder_map() is None
        with ward.run("r"):
            m = ward.placeholder_map()
            assert m is not None and ward.llm_placeholder_map() is m
        assert ward.placeholder_map() is None
        # outside a run every LLM call gets its own fresh map
        assert ward.llm_placeholder_map() is not ward.llm_placeholder_map()
        off = Ward(placeholders=False)
        with off.run("r"):
            assert off.placeholder_map() is None and off.llm_placeholder_map() is None


class TestVaultBacked:
    def test_conversation_survives_runs_and_can_be_forgotten(self):
        vault = MemoryVault()
        a = PlaceholderMap(vault=vault, conversation_id="conv-1")
        assert a.placeholder_for(NAME, "PERSON") == "<PERSON_1>"
        assert a.placeholder_for(SSN, "US_SSN") == "<SSN_1>"
        # nothing in the vault keys reveals the value or the conversation id
        keys = " ".join(vault._rows)
        assert NAME not in keys and SSN not in keys and "conv-1" not in keys

        b = PlaceholderMap(vault=vault, conversation_id="conv-1")  # a later run
        assert b.restore_text("<PERSON_1> <SSN_1>") == f"{NAME} {SSN}"
        assert b.placeholder_for(SSN, "US_SSN") == "<SSN_1>"
        assert b.placeholder_for("Bob Stone", "PERSON") == "<PERSON_2>"  # counter kept

        other = PlaceholderMap(vault=vault, conversation_id="conv-2")
        assert other.restore_text("<PERSON_1>") == "<PERSON_1>"

        assert b.forget_conversation() > 0
        c = PlaceholderMap(vault=vault, conversation_id="conv-1")
        assert c.restore_text("<PERSON_1>") == "<PERSON_1>"

    def test_a_later_run_knows_the_values_of_the_earlier_ones(self):
        """Nothing in this text shows what the number is. The key did, in a
        message of an earlier run: {"ssn": 234121999}."""
        vault, text = MemoryVault(), "Zorblax has 234121999, ref 5552"

        def known(conversation_id):
            m = PlaceholderMap(vault=vault, conversation_id=conversation_id)
            return [text[s.start:s.end] for s in m.find_known(text)]

        a = PlaceholderMap(vault=vault, conversation_id="conv-1")
        a.reserve("a literal <SSN_1>")  # so the first number has no value
        assert a.placeholder_for("234121999", "US_SSN") == "<SSN_2>"
        assert known("conv-1") == ["234121999"]
        b = PlaceholderMap(vault=vault, conversation_id="conv-1")
        b.placeholder_for("Zorblax", "PERSON")  # a new kind of value in a later run
        assert known("conv-1") == ["Zorblax", "234121999"] and known("conv-2") == []
        assert a.forget_conversation() > 0
        assert known("conv-1") == [] == a.find_known(text)

    def test_a_vault_that_is_not_there(self):
        """What it knows can be in the text, so nothing may go out."""
        class Down(MemoryVault):
            def get(self, token):
                raise VaultError("no connection")

        m = PlaceholderMap(vault=Down(), conversation_id="c")
        for _ in range(2):
            with pytest.raises(VaultError):
                m.find_known("Zorblax has 234121999")

    def test_vault_needs_conversation_id(self):
        with pytest.raises(ValueError):
            PlaceholderMap(vault=MemoryVault())

    def test_ward_run_with_conversation_id(self, otel):
        tracer, _ = otel
        vault = MemoryVault()
        w = Ward(tracer=tracer, placeholder_vault=vault)
        with w.run("turn1", conversation_id="c"):
            w.placeholder_map().placeholder_for(SSN, "US_SSN")
        with w.run("turn2", conversation_id="c"):
            assert w.placeholder_map().restore_text("<SSN_1>") == SSN
        with w.run("other"):  # no conversation id: plain in-memory map
            assert w.placeholder_map().restore_text("<SSN_1>") == "<SSN_1>"


# ---------------------------------------------------------------------------
# OpenAI client (mocked HTTP)
# ---------------------------------------------------------------------------


def _completion(n, content=None, tool_calls=None):
    msg = {"role": "assistant", "content": content}
    if tool_calls:
        msg["tool_calls"] = [
            {"id": f"call_{n}_{i}", "type": "function",
             "function": {"name": name, "arguments": json.dumps(args)}}
            for i, (name, args) in enumerate(tool_calls)]
    return {"id": f"cc_{n}", "object": "chat.completion", "created": 0, "model": "gpt-test",
            "choices": [{"index": 0, "message": msg,
                         "finish_reason": "tool_calls" if tool_calls else "stop"}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}


def _openai(bodies, replies, async_=False):
    import httpx
    import openai

    def handler(request):
        bodies.append(json.loads(request.content))
        return httpx.Response(200, json=replies[len(bodies) - 1])

    transport = httpx.MockTransport(handler)
    if async_:
        return openai.AsyncOpenAI(api_key="t", base_url="http://fake.local/v1",
                                  http_client=httpx.AsyncClient(transport=transport))
    return openai.OpenAI(api_key="t", base_url="http://fake.local/v1",
                         http_client=httpx.Client(transport=transport))


@needs_openai
class TestOpenAIPlaceholders:
    def test_request_has_placeholders_answer_is_restored(self, ward, otel):
        _, exporter = otel
        bodies = []
        client = ward.protect_openai(_openai(bodies, [_completion(
            1, content="Drafted a letter to <PERSON_1> about the form for SSN < SSN_1 >.",
            tool_calls=[("lookup", {"name": "<PERSON_1>", "ssn": "<SSN_1>"})])]))
        with ward.run("r"):
            resp = client.chat.completions.create(model="gpt-test", messages=[
                {"role": "user", "content": PROMPT}])
        sent = json.dumps(bodies[0])
        _no_raw(sent)
        content = bodies[0]["messages"][0]["content"]
        for p in ("<PERSON_1>", "<EMAIL_1>", "<SSN_1>", "<AWS_KEY_1>"):
            assert p in content
        msg = resp.choices[0].message
        assert msg.content == f"Drafted a letter to {NAME} about the form for SSN {SSN}."
        assert json.loads(msg.tool_calls[0].function.arguments) == {"name": NAME, "ssn": SSN}
        # the span keeps the placeholder version, never the real values
        _no_raw_in_spans(exporter)
        out = _spans(exporter, "chat gpt-test")[0].attributes["gen_ai.output.messages"]
        assert "PERSON_1" in out

    def test_consistent_across_turns_in_one_run(self, ward):
        bodies = []
        client = ward.protect_openai(_openai(bodies, [
            _completion(1, content="Hello <PERSON_1>."),
            _completion(2, content="<PERSON_1> and <PERSON_2> both have forms."),
        ]))
        with ward.run("r"):
            history = [{"role": "user", "content": f"I am {NAME}, ssn {SSN}."}]
            r1 = client.chat.completions.create(model="gpt-test", messages=history)
            assert r1.choices[0].message.content == f"Hello {NAME}."
            history += [r1.choices[0].message,  # the caller keeps the restored message
                        {"role": "user", "content": "Also add Bob Stone please."}]
            r2 = client.chat.completions.create(model="gpt-test", messages=history)
        second = json.dumps(bodies[1])
        _no_raw(second, RAW + ("Bob Stone",))
        msgs = bodies[1]["messages"]
        # Taintward adds one system line first (placeholder_instruction=True).
        assert msgs[0]["role"] == "system" and "Copy each placeholder exactly" in msgs[0]["content"]
        assert msgs[1]["content"] == "I am <PERSON_1>, ssn <SSN_1>."
        assert msgs[2]["content"] == "Hello <PERSON_1>."
        assert "<PERSON_2>" in msgs[3]["content"]
        assert r2.choices[0].message.content == f"{NAME} and Bob Stone both have forms."

    def test_runs_do_not_share_maps(self, ward):
        bodies = []
        client = ward.protect_openai(_openai(bodies, [
            _completion(1, content="ok <PERSON_1>"),
            _completion(2, content="ok <PERSON_1>"),
            _completion(3, content="ok <PERSON_1>"),
        ]))
        with ward.run("alice"):
            a = client.chat.completions.create(
                model="gpt-test", messages=[{"role": "user", "content": f"I am {NAME}."}])
        with ward.run("bob"):
            b = client.chat.completions.create(
                model="gpt-test", messages=[{"role": "user", "content": "I am Bob Stone."}])
        # no run: a fresh map for this call only, nothing to restore from
        c = client.chat.completions.create(
            model="gpt-test", messages=[{"role": "user", "content": "hello"}])
        assert a.choices[0].message.content == f"ok {NAME}"
        assert b.choices[0].message.content == "ok Bob Stone"
        assert c.choices[0].message.content == "ok <PERSON_1>"

    def test_async_client(self, ward):
        bodies = []
        client = ward.protect_openai(_openai(bodies, [_completion(1, content="hi <PERSON_1>")],
                                             async_=True))

        async def go():
            with ward.run("r"):
                return await client.chat.completions.create(
                    model="gpt-test", messages=[{"role": "user", "content": PROMPT}])

        resp = asyncio.run(go())
        _no_raw(bodies[0])
        assert resp.choices[0].message.content == f"hi {NAME}"

    def test_placeholders_off_sends_masks(self, otel):
        tracer, _ = otel
        w = Ward(tracer=tracer, placeholders=False)
        bodies = []
        client = w.protect_openai(_openai(bodies, [_completion(1, content="ok <PERSON_1>")]))
        with w.run("r"):
            resp = client.chat.completions.create(
                model="gpt-test", messages=[{"role": "user", "content": PROMPT}])
        content = bodies[0]["messages"][0]["content"]
        _no_raw(content)
        assert "[PII]" in content and "<PERSON_1>" not in content
        assert resp.choices[0].message.content == "ok <PERSON_1>"  # nothing restored


def _spans(exporter, name=None):
    return [s for s in exporter.get_finished_spans() if name is None or s.name == name]


@needs_anthropic
class TestAnthropicPlaceholders:
    def test_text_and_tool_use_are_restored(self, ward, otel):
        import anthropic
        try:
            import httpx2 as httpx
        except ImportError:
            import httpx
        _, exporter = otel
        bodies = []

        def handler(request):
            bodies.append(json.loads(request.content))
            return httpx.Response(200, json={
                "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-test",
                "content": [
                    {"type": "text", "text": "Writing to <PERSON_1> now."},
                    {"type": "tool_use", "id": "tu_1", "name": "send_email",
                     "input": {"to": "<EMAIL_1>", "body": "Dear <PERSON_1>"}}],
                "stop_reason": "tool_use", "stop_sequence": None,
                "usage": {"input_tokens": 1, "output_tokens": 1}})

        client = anthropic.Anthropic(api_key="t", base_url="http://fake.local",
                                     http_client=httpx.Client(transport=httpx.MockTransport(handler)))
        ward.protect_anthropic(client)
        with ward.run("r"):
            resp = client.messages.create(model="claude-test", max_tokens=50,
                                          system=f"key {AWS}",
                                          messages=[{"role": "user", "content": PROMPT}])
        _no_raw(bodies[0])
        assert "<AWS_KEY_1>" in bodies[0]["system"] and "<PERSON_1>" in json.dumps(bodies[0])
        assert resp.content[0].text == f"Writing to {NAME} now."
        assert resp.content[1].input == {"to": EMAIL, "body": f"Dear {NAME}"}
        _no_raw_in_spans(exporter)


# ---------------------------------------------------------------------------
# LangChain / LangGraph agent loop
# ---------------------------------------------------------------------------


def _lc_tools(seen):
    from langchain_core.tools import tool

    @tool
    def lookup(employee: str) -> str:
        """Look up an employee record (internal)."""
        seen["lookup"] = employee
        return f"{NAME}: ssn {SSN}, tax form missing"

    @tool
    def send_email(to: str, body: str) -> str:
        """Send an email (external)."""
        seen["send_email"] = {"to": to, "body": body}
        return "sent"

    @tool
    def store(record: str) -> str:
        """Save a note in the internal cache."""
        seen["store"] = record
        return "stored"

    @tool
    def audit_log(line: str) -> str:
        """Write a line to the audit log."""
        seen["audit_log"] = line
        return "logged"

    return [lookup, send_email, store, audit_log]


def _scripted(responses, requests):
    from langchain_core.language_models.fake_chat_models import (
        FakeMessagesListChatModel,
    )

    class FakeToolModel(FakeMessagesListChatModel):
        def bind_tools(self, tools, **kwargs):
            return self

        def _generate(self, messages, stop=None, run_manager=None, **kwargs):
            requests.append(list(messages))
            return super()._generate(messages, stop=stop, run_manager=run_manager, **kwargs)

    return FakeToolModel(responses=responses)


def _lc_script():
    from langchain_core.messages import AIMessage

    def call(i, name, args):
        return AIMessage("", tool_calls=[{"name": name, "args": args, "id": f"c{i}"}])

    # What a real model would write: it only ever saw the placeholders.
    return [
        call(1, "lookup", {"employee": "<PERSON_1>"}),
        call(2, "send_email", {"to": "<EMAIL_1>",
                               "body": "Hi <PERSON_1>, your tax form is missing (ssn <SSN_1>)."}),
        call(3, "store", {"record": "<PERSON_1> reminded, ssn <SSN_1>"}),
        call(4, "audit_log", {"line": "reminded <PERSON_1>"}),
        AIMessage("Done: emailed <PERSON_1> at <EMAIL_1> about the tax form. "
                  "<PERSON_7> is unknown."),
    ]


def _request_text(requests) -> str:
    return json.dumps([[(m.type, m.content, getattr(m, "tool_calls", None)) for m in r]
                       for r in requests], default=str)


@needs_langchain
class TestLangChainPlaceholders:
    def _run(self, ward, *, ainvoke=False):
        import warnings

        from langgraph.prebuilt import create_react_agent
        seen, requests = {}, []
        model = ward.protect_langchain_model(_scripted(_lc_script(), requests))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            agent = create_react_agent(model, ward.wrap_langchain_tools(_lc_tools(seen)))
        inp = {"messages": [("user", PROMPT)]}

        async def go():
            with ward.run("lg"):
                return await agent.ainvoke(inp)

        if ainvoke:
            out = asyncio.run(go())
        else:
            with ward.run("lg"):
                out = agent.invoke(inp)
        return out, seen, requests

    @pytest.mark.parametrize("ainvoke", [False, True])
    def test_agent_completes_task_without_leaking(self, ward, otel, ainvoke):
        _, exporter = otel
        out, seen, requests = self._run(ward, ainvoke=ainvoke)

        # 1. the provider only ever saw placeholders, stable over 5 turns
        text = _request_text(requests)
        assert len(requests) == 5
        _no_raw(text)
        for p in ("<PERSON_1>", "<EMAIL_1>", "<SSN_1>", "<AWS_KEY_1>"):
            assert p in text
        assert "<PERSON_2>" not in text and "<SSN_2>" not in text

        # 2. the caller gets the real values back (invented ones stay as they are)
        assert out["messages"][-1].content == (
            f"Done: emailed {NAME} at {EMAIL} about the tax form. <PERSON_7> is unknown.")

        # 3. internal tools: reversible token of the real value
        assert seen["lookup"] != NAME and _reverse(seen["lookup"]) == NAME
        _no_raw(seen["store"])
        ssn_token = seen["store"].rsplit("ssn ", 1)[1]
        assert _reverse(ssn_token) == SSN

        # 4. external tool: allow-listed "to" is real, the body is masked
        assert seen["send_email"]["to"] == EMAIL
        _no_raw(seen["send_email"]["body"])
        assert "[PII]" in seen["send_email"]["body"] and "<" not in seen["send_email"]["body"]

        # 5. log sink: masked, even for a bare known name
        assert seen["audit_log"] == "reminded [PII]"
        _no_raw_in_spans(exporter)

    def test_wrapped_tool_restores_per_destination(self, ward):
        """A tool called directly with placeholders (for example from a
        streamed answer that was not restored)."""
        seen = {}
        lookup, send_email, store, audit_log = ward.wrap_langchain_tools(_lc_tools(seen))
        with ward.run("r"):
            m = ward.placeholder_map()
            m.placeholder_for(SSN, "US_SSN")
            m.placeholder_for(EMAIL, "EMAIL_ADDRESS")
            store.invoke({"record": "ssn <SSN_1>"})
            send_email.invoke({"to": "<EMAIL_1>", "body": "ssn <SSN_1> <SSN_5>"})
            audit_log.invoke({"line": "ssn <SSN_1>"})
        assert _reverse(seen["store"].split()[1]) == SSN
        assert seen["send_email"] == {"to": EMAIL, "body": "ssn [PII] <SSN_5>"}
        assert seen["audit_log"] == "ssn [PII]"

    def test_redact_and_restore_message_roundtrip(self):
        from langchain_core.messages import AIMessage

        from taintward.sdk.integrations.langchain import redact_message, restore_message
        m = PlaceholderMap()
        msg = AIMessage(f"to {NAME}", tool_calls=[
            {"name": "t", "args": {"ssn": SSN}, "id": "1"}])
        red = redact_message(msg, DEST_LLM, placeholders=m)
        assert red.content == "to <PERSON_1>" and red.tool_calls[0]["args"] == {"ssn": "<SSN_1>"}
        back = restore_message(red, m)
        assert back.content == msg.content and back.tool_calls[0]["args"] == {"ssn": SSN}


# ---------------------------------------------------------------------------
# OpenAI Agents SDK
# ---------------------------------------------------------------------------


@needs_agents
@needs_openai
class TestOpenAIAgentsPlaceholders:
    def test_agent_tool_calls_with_placeholders(self, ward, otel):
        from agents import (
            Agent,
            OpenAIChatCompletionsModel,
            Runner,
            function_tool,
            set_tracing_disabled,
        )
        set_tracing_disabled(True)
        _, exporter = otel
        seen, bodies = {}, []

        @function_tool
        def send_email(to: str, body: str) -> str:
            """Send an email (external)."""
            seen["send_email"] = {"to": to, "body": body}
            return "sent"

        @function_tool
        def store(record: str) -> str:
            """Save a note (internal)."""
            seen["store"] = record
            return "stored"

        client = ward.protect_openai(_openai(bodies, [
            _completion(1, tool_calls=[
                ("send_email", {"to": "<EMAIL_1>", "body": "Hi <PERSON_1>, ssn <SSN_1>"}),
                ("store", {"record": "ssn <SSN_1>"})]),
            _completion(2, content="Emailed <PERSON_1>."),
        ], async_=True))
        agent = Agent(name="hr", instructions="HR bot",
                      model=OpenAIChatCompletionsModel(model="gpt-test", openai_client=client),
                      tools=ward.wrap_function_tools([send_email, store]))

        async def go():
            with ward.run("agents"):
                return await Runner.run(agent, PROMPT)

        result = asyncio.run(go())
        assert result.final_output == f"Emailed {NAME}."
        for b in bodies:
            _no_raw(b)
        assert "<SSN_1>" in json.dumps(bodies[0])
        assert seen["send_email"]["to"] == EMAIL
        _no_raw(seen["send_email"]["body"])
        assert _reverse(seen["store"].split()[1]) == SSN
        _no_raw_in_spans(exporter)


def test_placeholder_names_already_in_the_input_are_not_reused():
    # Found by fuzzing: a text that already held "<SSN_1>" gave the real SSN
    # that same name, and restore turned the literal one into the SSN too.
    m = PlaceholderMap()
    text = f"SSN {SSN}, the doc mentions <SSN_1> and [SSN_2]"
    out = redact_payload({"a": text}, DEST_LLM, placeholders=m)["a"]
    assert SSN not in out
    assert out.startswith("SSN <SSN_3>,")
    assert m.restore_text(out) == text
    # a name the map already gave out is still its own placeholder
    assert redact_payload(f"again {SSN} <SSN_3>", DEST_LLM, placeholders=m) == "again <SSN_3> <SSN_3>"


def test_placeholder_names_inside_json_arguments_are_reserved_too():
    # "\nSSN_1" in raw JSON is a bare SSN_1 once the JSON is parsed, and
    # restore reads tool call arguments parsed.
    m = PlaceholderMap()
    args = json.dumps({"note": f"SSN {SSN}\nSSN_1"})
    out = redact_payload(args, DEST_LLM, placeholders=m)
    assert SSN not in out
    assert json.loads(m.restore_text(out)) == {"note": f"SSN {SSN}\nSSN_1"}


def test_glued_bare_form_is_reserved_and_json_escapes_are_not_doubled():
    from taintward.sdk.redact import get_redactor

    # "...EXAMPLEEMAIL_1" is part of a word until the key before it is
    # redacted; then it is a bare EMAIL_1.
    m = PlaceholderMap()
    aws = "AKIA" + "IOSFODNN7EXAMPLE"  # AWS docs example key, split on purpose
    for text in (f"{aws}EMAIL_1 and {EMAIL}",
                 f"{EMAIL} ghp_{'a1B2' * 9}EMAIL_1",  # glued after a digit
                 f"{EMAIL} EMAIL_1ghp_{'a1B2' * 9}"):  # glued before a token
        m = PlaceholderMap()
        out = redact_payload(text, DEST_LLM, placeholders=m)
        assert m.restore_text(out) == text, out
    # A value inside JSON text with an escape ("\\n") is kept unescaped, so
    # restore inside the parsed JSON does not double the backslash.
    from taintward.sdk import detect

    m = PlaceholderMap()
    args = json.dumps({"note": "lives at 12 Main St\nSpringfield"})
    start = args.index("12 Main")
    end = args.index("field") + len("field")
    det = detect.Detection("LOCATION", start, end, 0.9, Sensitivity.PII, "x")
    out = get_redactor().redact_text(args, [det], DEST_LLM, placeholders=m)
    assert out == '{"note": "lives at <LOCATION_1>"}'
    assert json.loads(m.restore_text(out)) == json.loads(args)


def test_a_span_never_cuts_a_json_escape_in_two():
    # Found by fuzzing: a span ending between "\" and "n" left a backslash in
    # the stored value; one starting there left "\<PERSON_1>" (bad JSON).
    from taintward.sdk import detect
    from taintward.sdk.redact import get_redactor

    args = json.dumps({"note": "Alice Lee\nBob été \U0001F600Ann"}, ensure_ascii=True)
    cut = args.index("\\") + 1
    pair = args.index("\\ude00")  # second half of the emoji's surrogate pair
    for start, end in [(args.index("Alice"), cut), (cut, cut + 4),
                       (args.index("Bob"), args.index("u00e9") + 2),
                       (pair + 1, args.index("Ann") + 3)]:
        m = PlaceholderMap()
        det = detect.Detection("PERSON", start, end, 0.9, Sensitivity.PII, "x")
        out = get_redactor().redact_text(args, [det], DEST_LLM, placeholders=m)
        json.loads(out)
        assert json.loads(m.restore_text(out)) == json.loads(args), (start, end, out)


# --- Names that a conversation goes on with, without the values ---------------

BOB, ALICE, CAROL, DAVE = (f"{name}@example.com" for name in ("bob", "alice", "carol", "dave"))


def _map(*values):
    m = PlaceholderMap()
    for value in values:
        m.placeholder_for(value, "EMAIL")
    return m


def _held(m):
    """All that a snapshot of the names holds, as one text."""
    return repr([v for name in m.names().__dataclass_fields__ for v in [getattr(m.names(), name)]])


def test_a_later_map_gives_each_value_the_name_that_it_had():
    earlier = _map(BOB, ALICE).names()
    m = PlaceholderMap()
    assert m.go_on_from([earlier])
    assert m.placeholder_for(CAROL, "EMAIL") == "<EMAIL_3>"  # not one of the earlier names
    assert m.placeholder_for(ALICE, "EMAIL") == "<EMAIL_2>"
    # Nobody has said again who the first one is. No value was kept.
    assert m.restore("<EMAIL_1> <EMAIL_2> <EMAIL_3>") == f"<EMAIL_1> {ALICE} {CAROL}"
    assert m.forgot() and BOB not in repr(vars(m))
    assert not any(v in _held(_map(BOB, ALICE)) for v in (BOB, ALICE))


def test_the_names_of_a_moment_do_not_change_later():
    old = _map(BOB)
    earlier = old.names()
    old.placeholder_for(ALICE, "EMAIL")
    m = PlaceholderMap()
    assert m.go_on_from([earlier])
    assert m.placeholder_for(CAROL, "EMAIL") == "<EMAIL_2>"
    assert m.placeholder_for(ALICE, "EMAIL") == "<EMAIL_3>"


def test_a_name_with_two_values_stands_for_none_of_them():
    """Two conversations that an application puts together."""
    one, other = _map(BOB, ALICE).names(), _map(CAROL).names()
    for order in ([one, other], [other, one]):
        m = PlaceholderMap()
        assert m.go_on_from(order)
        assert [m.placeholder_for(v, "EMAIL") for v in (ALICE, BOB, CAROL)] == ["<EMAIL_2>", "<EMAIL_3>", "<EMAIL_4>"]
        assert m.restore("<EMAIL_1>") == "<EMAIL_1>"


def test_a_map_that_uses_a_name_already_cannot_go_on():
    for used in (_map(CAROL), _map(DAVE, BOB)):  # another value has the name, or the value another name
        before = dict(used._by_value)
        assert not used.go_on_from([_map(BOB, ALICE).names()])
        assert used._by_value == before
        assert used.placeholder_for("eve@example.com", "EMAIL") == f"<EMAIL_{len(before) + 1}>"
    same = _map(BOB)
    assert same.go_on_from([_map(BOB, ALICE).names()])
    assert same.placeholder_for(CAROL, "EMAIL") == "<EMAIL_3>"


def test_numbers_go_on_also_when_no_value_is_known():
    """The model knows names, but this process knows none of the values."""
    m = PlaceholderMap()
    m.start_after(500)
    m.reserve("<EMAIL_501>")
    for earlier in ([m.names()], [_map().names(), m.names()], [m.names(), _map().names()]):
        later = PlaceholderMap()
        assert later.go_on_from(earlier)
        assert later.placeholder_for(BOB, "EMAIL") == "<EMAIL_502>"


def test_a_name_that_nobody_could_restore_is_not_given_later():
    old = _map(BOB)
    old.reserve("The model made up <EMAIL_2>.")
    m = PlaceholderMap()
    assert m.go_on_from([old.names()])
    assert m.placeholder_for(ALICE, "EMAIL") == "<EMAIL_3>"
    for used in (_map(CAROL, DAVE), _map(BOB, ALICE)):  # it is somebody's name there
        assert not used.go_on_from([old.names()])


@pytest.mark.parametrize("wrote, gave, value", [
    ("Ask <EMAIL_1>, please.", f"Ask {BOB}, please.", BOB),
    ("<EMAIL_1>", BOB, BOB),
    ('{"to": "<PERSON_1>", "n": 1}', '{"to": "Jo \\"J\\" Fox", "n": 1}', 'Jo "J" Fox'),
    ("<PERSON_1><EMAIL_1>", f'Jo "J" Fox{BOB}', 'Jo "J" Fox'),
    ("Ask <EMAIL_1>, please.", f"Ask {ALICE}, please.", None),  # the application has changed it
    ("Ask <EMAIL_1>, please.", "Ask", None),
    ("Ask <EMAIL_9>, please.", f"Ask {BOB}, please.", None),
])
def test_a_value_is_learned_from_what_the_application_got(wrote, gave, value):
    old = _map(BOB)
    old.placeholder_for('Jo "J" Fox', "PERSON")
    m = PlaceholderMap()
    m.go_on_from([old.names()])
    m.learn(wrote, gave)
    names = {BOB: "<EMAIL_1>", 'Jo "J" Fox': "<PERSON_1>"}
    known = {v: n for v, n in names.items() if m.lookup(n) == v}
    assert (value in known) if value else not known
    assert set(known.values()) == m.unmet  # no message has shown it yet


def test_the_names_of_a_long_conversation_are_cheap():
    """Each answer takes a snapshot. It must not copy all names each time."""
    m, taken = PlaceholderMap(), []
    start = time.perf_counter()
    for i in range(3000):
        m.placeholder_for(f"user{i}@example.com", "EMAIL")
        taken.append(m.names())
    assert time.perf_counter() - start < 3
    assert sum(n.weight for n in taken) < 3000 * 600
    assert taken[-1].go_on_from(taken[7]) and not taken[7].go_on_from(taken[8])
