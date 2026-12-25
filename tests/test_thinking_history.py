"""Conversations with thinking blocks (Claude).

Claude signs a thinking block together with everything before it: the system
prompt, the tools and all earlier messages. A request that sends the block
back after any of that changed is refused with a 400 error, and so is every
later request of the conversation. The fake API here runs the check as it is
documented, so a change that Taintward makes to text that was already sent
fails the test the way it would fail in production."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import re

import pytest
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from taintward.sdk.integrations import Ward
from tests.wire import another_process

anthropic = pytest.importorskip("anthropic")
try:
    import httpx2 as hx

    anthropic.Anthropic(api_key="t", http_client=hx.Client())
except (ImportError, TypeError):
    import httpx as hx

EMAIL, SSN = "bob@example.com", "234-12-1234"
RAW = (EMAIL, SSN)


def _content(message: dict) -> list:
    c = message["content"]
    return c if isinstance(c, list) else [{"type": "text", "text": c}]


def _seen(value):
    """What the check compares: no cache markers, no empty fields (but all of
    a tool call's arguments)."""
    if isinstance(value, dict):
        return {k: v if k == "input" else _seen(v) for k, v in value.items()
                if k != "cache_control" and v is not None}
    return [_seen(v) for v in value] if isinstance(value, list) else value


def _hash(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()[:20]


def _no_thinking(blocks: list) -> list:
    return [b for b in _seen(blocks) if b["type"] != "thinking"]


def _signature(body: dict, before: list, thinking: str) -> str:
    """``before``: the blocks of the same message in front of the thinking."""
    turns: list = []
    for m in body["messages"]:  # neighbours with the same role are the same as one message
        if not turns or turns[-1][0] != m["role"]:
            turns.append([m["role"], []])
        turns[-1][1].extend(_no_thinking(_content(m)))
    prefix = [_seen(body.get("system")), _seen(body.get("tools")), turns, _no_thinking(before)]
    return f"{_hash(prefix)}.{_hash(thinking)}"


def misfit(body: dict, *conversations: list) -> str | None:
    """What is wrong with the thinking blocks of a request, or None.
    ``conversations``: its messages. More than one: the same with other
    messages at the start."""
    messages = conversations[0]
    for i, m in enumerate(messages):
        blocks = _content(m)
        for j, b in enumerate(blocks):
            if b["type"] != "thinking":
                continue
            want = []
            for c in conversations:
                at = len(c) - len(messages) + i
                before = _content(c[at])[:j - len(blocks)]
                want.append(_signature({**body, "messages": c[:at]}, before, b["thinking"]))
            prefix, text, _ = b["signature"].split(".")
            if text != want[0].split(".")[1]:
                return f"messages.{i}.content.{j}: `thinking` blocks cannot be modified"
            if prefix not in [w.split(".")[0] for w in want]:
                return f"messages.{i}.content.{j}: bound to a different conversation"
    return None


class Api:
    """A Messages API with scripted answers that checks thinking blocks."""

    def __init__(self, *answers: list):
        self.answers = list(answers)
        self.bodies: list[dict] = []
        self.errors: list[str] = []

    def answer(self, body: dict) -> tuple[int, dict]:
        self.bodies.append(body)
        wrong = misfit(body, body["messages"])
        return self._refuse(wrong) if wrong else self._next(body, body["messages"])

    def _next(self, body: dict, messages: list) -> tuple[int, dict]:
        answer = self.answers.pop(0)
        blocks, start = [dict(b) for b in (answer(messages) if callable(answer) else answer)], 0
        for j, b in enumerate(blocks):
            if b["type"] == "compaction":  # a summary: it replaces everything before it
                messages, start = [], j
            if b["type"] == "thinking":
                signature = _signature({**body, "messages": messages}, blocks[start:j], b["thinking"])
                b["signature"] = f"{signature}.{len(self.bodies)}-{j}"
        tool = any(b["type"] == "tool_use" for b in blocks)
        return 200, {"id": "m", "type": "message", "role": "assistant", "model": "claude-test",
                     "content": blocks, "stop_reason": "tool_use" if tool else "end_turn",
                     "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}}

    def _refuse(self, message: str) -> tuple[int, dict]:
        self.errors.append(message)
        return 400, {"type": "error", "error": {"type": "invalid_request_error", "message": message}}

    def __call__(self, request, lib=hx):
        body = json.loads(request.content)
        status, answer = self.answer(body)
        if status == 200 and body.get("stream"):
            return lib.Response(200, content=_sse(answer).encode(),
                                headers={"content-type": "text/event-stream"})
        return lib.Response(status, json=answer)

    def check(self, requests: int) -> None:
        assert self.errors == []
        assert len(self.bodies) == requests and not self.answers
        assert not any(v in json.dumps(self.bodies) for v in RAW)


def _sse(answer: dict) -> str:
    events = [{"type": "message_start", "message": {**answer, "content": [], "stop_reason": None}}]
    for i, b in enumerate(answer["content"]):
        if b["type"] == "compaction":  # one with a signature comes whole
            events.append({"type": "content_block_start", "index": i,
                           "content_block": b if "signature" in b else {**b, "content": None}})
            if "signature" not in b:
                events.append({"type": "content_block_delta", "index": i,
                               "delta": {"type": "compaction_delta", "content": b["content"]}})
            events.append({"type": "content_block_stop", "index": i})
            continue
        field, delta = {"thinking": ("thinking", "thinking_delta"), "text": ("text", "text_delta"),
                        "tool_use": ("partial_json", "input_json_delta")}[b["type"]]
        text = json.dumps(b["input"]) if b["type"] == "tool_use" else b[field]
        empty = {"thinking": {"thinking": "", "signature": ""}, "text": {"text": ""},
                 "tool_use": {"input": {}}}[b["type"]]
        events.append({"type": "content_block_start", "index": i, "content_block": {**b, **empty}})
        events += [{"type": "content_block_delta", "index": i,
                    "delta": {"type": delta, field: text[k:k + 4]}} for k in range(0, len(text), 4)]
        if b["type"] == "thinking":
            events.append({"type": "content_block_delta", "index": i,
                           "delta": {"type": "signature_delta", "signature": b["signature"]}})
        events.append({"type": "content_block_stop", "index": i})
    events += [{"type": "message_delta", "delta": {"stop_reason": answer["stop_reason"],
                                                   "stop_sequence": None},
                "usage": {"output_tokens": 1}}, {"type": "message_stop"}]
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events)


def T(text=""):
    return {"type": "thinking", "thinking": text}


def X(text):
    return {"type": "text", "text": text}


def U(id_, **args):
    return {"type": "tool_use", "id": id_, "name": "lookup", "input": args}


def result(id_, text):
    return {"role": "user", "content": [{"type": "tool_result", "tool_use_id": id_, "content": text}]}


def user(text):
    return {"role": "user", "content": text}


TOOLS = [{"name": "lookup", "description": "Look something up", "input_schema": {"type": "object"}}]

# name: the user's first words, the answers of the model, what the app sends after each
FLOWS = {
    "the first value comes from a tool": (
        "Look up customer 42.",
        [[T(), U("t1", id=42)], [T(), U("t2", q="<EMAIL_1>")], [T(), X("It is <EMAIL_1>.")]],
        [result("t1", f'{{"email": "{EMAIL}"}}'), result("t2", "found")]),
    "more values come later": (
        f"Write to {EMAIL}.",
        [[T(), U("t1", to="<EMAIL_1>")], [T(), X("Done.")], [T(), X("Yes, <SSN_1>.")]],
        [result("t1", "sent"), user(f"Mine is SSN {SSN}. Did you get it?")]),
    "thinking without the angle brackets": (
        f"Write to {EMAIL}.",
        [[T("The user gave EMAIL_1, [EMAIL_1] or `<email 1>`."), U("t1", to="<EMAIL_1>")], [X("Done.")]],
        [result("t1", "sent")]),
    "thinking with a number of its own": (
        "Hello",
        [[T("An SSN looks like 900-12-3456 or 234-12-1235."), X("Hi")], [T(), X("Fine.")]],
        [user("How are you?")]),
    "text and a call in front of a thinking block": (
        f"Write to {EMAIL}.",
        [[T(), X("I write to EMAIL_1."), T("ok"), U("t0", to="EMAIL_1"), T("and EMAIL_1"),
          U("t1", to="<EMAIL_1>")], [T(), X("Done.")]],
        [{"role": "user", "content": [*result("t0", "sent")["content"], *result("t1", "sent")["content"]]}]),
    "a value is recognized later": (  # by its key
        "Look for 234121999.",
        [[T(), U("t1", id=1)], [T(), X("I see.")], [T(), X("Yes.")]],
        [result("t1", '{"ssn": "234121999"}'), user("Do you know 234121999 now?")]),
    "a call with an empty argument": (
        f"Write to {EMAIL}.",
        [[T(), U("t0", to="<EMAIL_1>", cc=None, extra={"note": None}), T("and"), U("t1", cc=None)],
         [T(), X("Done.")], [X("Yes.")]],
        [{"role": "user", "content": [*result("t0", "sent")["content"], *result("t1", "sent")["content"]]},
         user("Thanks")]),
    "no personal data": (
        "Hello", [[T(), X("Hi")], [X("Fine.")]], [user("How are you?")]),
}


def _client(ward, api, cls=None):
    is_async = cls is not None
    transport = hx.MockTransport(api)
    http = hx.AsyncClient(transport=transport) if is_async else hx.Client(transport=transport)
    make = cls or anthropic.Anthropic
    return ward.protect_anthropic(make(api_key="t", base_url="http://fake.local", max_retries=0,
                                       http_client=http))


def _ask(client, how, **request):
    if how == "create":
        return client.messages.create(**request)
    if how == "stream=True":
        from anthropic.lib.streaming import MessageStream  # the SDK's own accumulator
        with client.messages.stream(**request) as s:
            assert isinstance(s, MessageStream)
            for _ in s:
                pass
            return s.get_final_message()
    raise AssertionError(how)


def _shown(thinking, rest):
    """Restored for the app. In thinking text only the exact form is: there,
    the way back has to be certain."""
    assert "<EMAIL_1>" not in str(thinking)
    assert "EMAIL_1" not in str(rest)


def _plain_client(how):
    def talk(ward, api, first, more, rounds, cut=None):
        client = _client(ward, api)
        messages = [user(first)]
        for k in range(rounds):
            r = _ask(client, how, model="claude-test", max_tokens=9, system="You help.", tools=TOOLS,
                     messages=messages)
            shown = [b.model_dump() for b in r.content]
            _shown(shown, [b for b in shown if b["type"] != "thinking"])
            messages += [{"role": "assistant", "content": r.content}, *more[k:k + 1]]
            messages = messages[-3:] if k == cut else messages
        return str(shown)
    return talk


def _langchain(how):
    def talk(ward, api, first, more, rounds, cut=None):
        lc = pytest.importorskip("langchain_anthropic")
        from langchain_core.messages import HumanMessage, SystemMessage, ToolMessage

        from taintward.sdk.integrations.langchain import protect_chat_model
        model = lc.ChatAnthropic(model="claude-test", api_key="t", max_tokens=9, max_retries=0)
        model.__dict__["_client"] = anthropic.Anthropic(
            api_key="t", base_url="http://fake.local", max_retries=0,
            http_client=hx.Client(transport=hx.MockTransport(api)))
        model = protect_chat_model(model, ward=ward).bind_tools(TOOLS)
        messages = [SystemMessage("You help."), HumanMessage(first)]
        for k in range(rounds):
            if how == "stream":
                chunks = list(model.stream(messages))
                r = chunks[0] + chunks[1:]
            else:
                r = model.invoke(messages)
            blocks = r.content if isinstance(r.content, list) else [X(r.content)]
            _shown(blocks, [r.tool_calls, [b for b in blocks if b["type"] != "thinking"]])
            messages.append(r)
            for m in more[k:k + 1]:
                messages += [ToolMessage(b["content"], tool_call_id=b["tool_use_id"])
                             if b["type"] == "tool_result" else HumanMessage(b["text"])
                             for b in _content(m)]
            messages = [messages[0], *messages[-3:]] if k == cut else messages
        return str(blocks)
    return talk


def _litellm(how):
    def talk(ward, api, first, more, rounds, cut=None):
        litellm = pytest.importorskip("litellm")
        import httpx
        from litellm.llms.custom_httpx.http_handler import HTTPHandler

        from taintward.sdk.integrations.litellm import protect_litellm

        class Module:  # not the real one: that would stay patched
            completion = staticmethod(litellm.completion)
        protect_litellm(Module, ward=ward)
        http = HTTPHandler()
        http.client = httpx.Client(transport=httpx.MockTransport(lambda request: api(request, httpx)))
        tools = [{"type": "function", "function": {"name": "lookup", "description": "Look something up",
                                                   "parameters": {"type": "object", "properties": {}}}}]
        messages = [{"role": "system", "content": "You help."}, user(first)]
        for k in range(rounds):
            r = Module.completion(model="anthropic/claude-test", api_key="t", client=http, max_tokens=9,
                                  api_base="http://fake.local", tools=tools, messages=messages,
                                  stream=how == "stream", num_retries=0)
            if how == "stream":
                r = litellm.stream_chunk_builder(list(r))
            message = r.choices[0].message
            calls = [c.function.arguments for c in message.tool_calls or []]
            _shown(getattr(message, "thinking_blocks", None), [message.content, calls])
            messages.append(message if k % 2 else message.model_dump())
            for m in more[k:k + 1]:
                messages += [{"role": "tool", "tool_call_id": b["tool_use_id"], "content": b["content"]}
                             if b["type"] == "tool_result" else user(b["text"]) for b in _content(m)]
            messages = [messages[0], *messages[-3:]] if k == cut else messages
        return message.content
    return talk


def _litellm_proxy(how):
    """The guardrail of the LiteLLM proxy, for a client of its ``/v1/messages``.
    The model goes by a name of the proxy's own."""
    def talk(ward, api, first, more, rounds, cut=None):
        pytest.importorskip("litellm")
        from taintward.sdk.integrations.litellm import TaintwardGuardrail
        guard = TaintwardGuardrail(ward=ward, guardrail_name="taintward")

        async def ask(messages):
            data = {"model": "fast", "max_tokens": 9, "system": "You help.", "messages": messages,
                    "stream": how == "stream", "litellm_metadata": {}}
            data = await guard.async_pre_call_hook(None, None, data, "anthropic_messages")
            status, answer = api.answer({k: v for k, v in data.items() if k != "litellm_metadata"})
            if status != 200:
                raise AssertionError(answer)
            if how != "stream":
                return (await guard.async_post_call_success_hook(data, None, answer))["content"]
            raw = _sse(answer).encode()

            async def provider():
                for i in range(0, len(raw), 50):
                    yield raw[i:i + 50]
            out = [c async for c in guard.async_post_call_streaming_iterator_hook(None, provider(), data)]
            return _read_sse(b"".join(out).decode())

        messages = [user(first)]
        for k in range(rounds):
            blocks = asyncio.run(ask(json.loads(json.dumps(messages))))
            _shown(blocks, [b for b in blocks if "thinking" not in b["type"]])
            messages += [{"role": "assistant", "content": blocks}, *more[k:k + 1]]
            messages = messages[-3:] if k == cut else messages
        return str(blocks)
    return talk


def _read_sse(text: str) -> list:
    """The content blocks of a stream, the way a client puts them together."""
    blocks: list = []
    for line in text.splitlines():
        event = json.loads(line[6:]) if line.startswith("data: ") else {}
        if event.get("type") == "content_block_start":
            blocks.append(dict(event["content_block"]))
        delta = event.get("delta") or {}
        for field, target in (("text", "text"), ("thinking", "thinking"), ("signature", "signature"),
                              ("partial_json", "json"), ("content", "content")):
            if field in delta:
                blocks[event["index"]][target] = (blocks[event["index"]].get(target) or "") + delta[field]
    for block in blocks:
        if "json" in block:
            block["input"] = json.loads(block.pop("json"))
    return blocks


def _pydantic_ai(how):
    def talk(ward, api, first, more, rounds, cut=None):
        pytest.importorskip("pydantic_ai")
        from pydantic_ai import direct
        from pydantic_ai.messages import (
            InstructionPart,
            ModelMessagesTypeAdapter,
            ModelRequest,
            ThinkingPart,
            ToolReturnPart,
            UserPromptPart,
        )
        from pydantic_ai.models import ModelRequestParameters
        from pydantic_ai.models.anthropic import AnthropicModel
        from pydantic_ai.providers.anthropic import AnthropicProvider
        from pydantic_ai.tools import ToolDefinition

        from taintward.sdk.integrations.pydanticai import protect_model
        client = anthropic.AsyncAnthropic(
            api_key="t", base_url="http://fake.local", max_retries=0,
            http_client=hx.AsyncClient(transport=hx.MockTransport(api)))
        model = protect_model(AnthropicModel("claude-test", provider=AnthropicProvider(
            anthropic_client=client)), ward=ward)
        params = ModelRequestParameters(
            function_tools=[ToolDefinition(name="lookup", description="Look something up")],
            instruction_parts=[InstructionPart(content="You help.")])

        async def ask(messages):
            if how == "request":
                return await direct.model_request(model, messages, model_request_parameters=params)
            async with direct.model_request_stream(model, messages,
                                                   model_request_parameters=params) as stream:
                async for _ in stream:
                    pass
                return stream.get()

        async def rounds_():
            messages = [ModelRequest(parts=[UserPromptPart(first)])]
            for k in range(rounds):
                r = await ask(messages)
                _shown([p for p in r.parts], [p for p in r.parts if not isinstance(p, ThinkingPart)])
                messages.append(r)
                for m in more[k:k + 1]:
                    messages.append(ModelRequest(parts=[
                        ToolReturnPart("lookup", b["content"], b["tool_use_id"])
                        if b["type"] == "tool_result" else UserPromptPart(b["text"])
                        for b in _content(m)]))
                if k % 2:  # stored and loaded again
                    messages = ModelMessagesTypeAdapter.validate_json(
                        ModelMessagesTypeAdapter.dump_json(messages))
                messages = messages[-3:] if k == cut else messages
            return str(r.parts)
        return asyncio.run(rounds_())
    return talk


def _llamaindex(how):
    def talk(ward, api, first, more, rounds, cut=None):
        pytest.importorskip("llama_index.llms.anthropic")
        from llama_index.core.base.llms.types import ChatMessage, ThinkingBlock
        from llama_index.llms.anthropic import Anthropic

        from taintward.sdk.integrations.llamaindex import protect_llm
        llm = Anthropic(model="claude-opus-5-6", api_key="t", max_tokens=9)  # a name it knows
        llm._client = anthropic.Anthropic(api_key="t", base_url="http://fake.local", max_retries=0,
                                          http_client=hx.Client(transport=hx.MockTransport(api)))
        llm = protect_llm(llm, ward=ward)
        messages = [ChatMessage(role="system", content="You help."), ChatMessage(role="user", content=first)]
        for k in range(rounds):
            if how == "stream":
                *_, r = llm.stream_chat(messages, tools=TOOLS)
            else:
                r = llm.chat(messages, tools=TOOLS)
            blocks = r.message.blocks
            _shown(blocks, [b for b in blocks if not isinstance(b, ThinkingBlock)])
            messages.append(r.message)
            messages += [ChatMessage(role="tool", content=b["content"],
                                     additional_kwargs={"tool_call_id": b["tool_use_id"]})
                         if b["type"] == "tool_result" else ChatMessage(role="user", content=b["text"])
                         for m in more[k:k + 1] for b in _content(m)]
            if k % 2:  # stored and loaded again
                messages = [ChatMessage.model_validate_json(m.model_dump_json()) for m in messages]
            messages = [messages[0], *messages[-3:]] if k == cut else messages
        return str(blocks)
    return talk


def _google_adk(how):
    def talk(ward, api, first, more, rounds, cut=None):
        pytest.importorskip("google.adk")
        from google.adk.models.anthropic_llm import AnthropicLlm
        from google.adk.models.llm_request import LlmRequest
        from google.genai import types

        from taintward.sdk.integrations.google_adk import protect_model
        model = protect_model(AnthropicLlm(model="claude-test", client=anthropic.AsyncAnthropic(
            api_key="t", base_url="http://fake.local", max_retries=0,
            http_client=hx.AsyncClient(transport=hx.MockTransport(api)))), ward=ward)
        tools = [types.Tool(function_declarations=[
            types.FunctionDeclaration(name="lookup", description="Look something up")])]

        def part(b):
            if b["type"] != "tool_result":
                return types.Part(text=b["text"])
            return types.Part(function_response=types.FunctionResponse(
                id=b["tool_use_id"], name="lookup", response={"result": b["content"]}))

        async def rounds_():
            contents = [types.Content(role="user", parts=[types.Part(text=first)])]
            for k in range(rounds):
                request = LlmRequest(
                    model="claude-test", contents=[c.model_copy(deep=True) for c in contents],
                    config=types.GenerateContentConfig(system_instruction="You help.", tools=tools))
                *_, r = [r async for r in model.generate_content_async(request, stream=how == "stream")]
                parts = r.content.parts
                _shown(parts, [p for p in parts if not p.thought])
                contents.append(r.content)
                contents += [types.Content(role="user", parts=[part(b) for b in _content(m)])
                             for m in more[k:k + 1]]
                if k % 2:  # stored and loaded again
                    contents = [types.Content.model_validate_json(c.model_dump_json()) for c in contents]
                contents = contents[-3:] if k == cut else contents
            return str(parts)
        return asyncio.run(rounds_())
    return talk


def _crewai(how):
    """CrewAI puts the thinking blocks of its last text answer back itself."""
    def talk(ward, api, first, more, rounds, cut=None):
        pytest.importorskip("crewai")
        from crewai.llms.providers.anthropic.completion import AnthropicCompletion

        from taintward.sdk.integrations.crewai import protect_llm
        llm = AnthropicCompletion(model="claude-test", api_key="t", max_tokens=9, stream=how == "stream",
                                  thinking={"type": "enabled", "budget_tokens": 5})
        llm._client = anthropic.Anthropic(api_key="t", base_url="http://fake.local", max_retries=0,
                                          http_client=hx.Client(transport=hx.MockTransport(api)))
        llm = protect_llm(llm, ward=ward)
        messages = [{"role": "system", "content": "You help."}, user(first)]
        for k in range(rounds):
            r = llm.call(messages, tools=TOOLS)
            _shown("", r)
            if isinstance(r, str):
                messages.append({"role": "assistant", "content": r})
            else:
                messages.append({"role": "assistant", "content": None, "tool_calls": [
                    {"id": c.id, "type": "function",
                     "function": {"name": c.name, "arguments": json.dumps(c.input)}} for c in r]})
            messages += [{"role": "tool", "tool_call_id": b["tool_use_id"], "name": "lookup",
                          "content": b["content"]} if b["type"] == "tool_result" else user(b["text"])
                         for m in more[k:k + 1] for b in _content(m)]
            messages = [messages[0], *messages[-3:]] if k == cut else messages
        return str(r)
    return talk


TALKS = {"create": _plain_client("create"), "stream=True": _plain_client("stream=True"),
         "langchain": _langchain("invoke"), "langchain stream": _langchain("stream"),
         "litellm": _litellm("completion"), "litellm stream": _litellm("stream"),
         "proxy": _litellm_proxy("messages"), "proxy stream": _litellm_proxy("stream"),
         "pydantic-ai": _pydantic_ai("request"), "pydantic-ai stream": _pydantic_ai("stream"),
         "llamaindex": _llamaindex("chat"), "llamaindex stream": _llamaindex("stream"),
         "google-adk": _google_adk("request"), "google-adk stream": _google_adk("stream"),
         "crewai": _crewai("call"), "crewai stream": _crewai("stream")}


@pytest.mark.parametrize("in_run", [True, False], ids=["run", "no run"])
@pytest.mark.parametrize("how", TALKS)
@pytest.mark.parametrize("name", FLOWS)
def test_history_stays_valid(name, how, in_run):
    first, answers, more = FLOWS[name]
    if how.startswith("litellm") and any(
            b["type"] == "thinking" and i and a[i - 1]["type"] != "thinking"
            for a in answers for i, b in enumerate(a)):
        pytest.skip("LiteLLM puts all thinking blocks first: refused without Taintward, too")
    if how.startswith(("llamaindex", "google-adk")):  # they lose a thinking block without text
        answers = [[T(b["thinking"] or "Let me see.") if b["type"] == "thinking" else b for b in a]
                   for a in answers]
    api, ward = Api(*answers), Ward()
    with ward.run("test") if in_run else contextlib.nullcontext():
        TALKS[how](ward, api, first, more, len(answers))
    api.check(len(answers))


@pytest.mark.parametrize("name", FLOWS)
def test_apps_can_leave_out_old_thinking(name):
    """A common way to save tokens: only the newest answer keeps its thinking
    blocks. What is in front of them must still go out the way it did."""
    first, answers, more = FLOWS[name]
    answers = [*answers, [T(), X("And <EMAIL_1>.")], [X("Bye.")]]
    more = [*more, user("Next"), user("Last")]
    api, ward = Api(*answers), Ward()
    client = _client(ward, api)
    messages = [user(first)]
    for k in range(len(answers)):
        r = client.messages.create(model="claude-test", max_tokens=9, messages=messages)
        for m in messages:
            if m["role"] == "assistant":
                m["content"] = [b for b in m["content"] if b.type != "thinking"]
        messages += [{"role": "assistant", "content": r.content}, *more[k:k + 1]]
    api.check(len(answers))


class OldApi(Api):
    """A model that does not check where its thinking blocks stand, but reads
    them. They have the placeholders of that time in them."""

    def answer(self, body: dict) -> tuple[int, dict]:
        self.bodies.append(body)
        return self._next(body, body["messages"])


@pytest.mark.parametrize("in_run", [True, False], ids=["run", "no run"])
@pytest.mark.parametrize("how", TALKS)
def test_a_name_in_old_thinking_means_no_other_value(how, in_run):
    """An app can leave out old messages. The names in the thinking blocks that
    are left still mean the same values, and a new value does not get one."""
    alice, carol = "alice@example.com", "carol@example.com"
    api, ward = OldApi([T("Hm."), X("Hello.")], [T("I write to her."), X("Done.")], [X("I wrote to <EMAIL_2>.")]), Ward()
    with ward.run("test") if in_run else contextlib.nullcontext():
        last = TALKS[how](ward, api, f"I am {EMAIL}", [user(f"Write to {alice}"), user(f"And to {carol}")], 3, cut=1)
    assert f"I wrote to {alice}" in last
    api.check(3)
    assert "Hello." not in json.dumps(api.bodies[2])
    assert not any(v in json.dumps(api.bodies) for v in (alice, carol))


# How the requests of a conversation come: each on its own, each in a run, or
# in runs that have already asked about somebody else.
WAYS = ["no run", "a run each", "a run each, with other calls"]


@contextlib.contextmanager
def _way(way, ward, client, turn):
    with ward.run("turn") if way != "no run" else contextlib.nullcontext():
        if "other" in way and turn:
            client.messages.create(model="claude-test", max_tokens=9, messages=[user("Is zoe@example.net a person?")])
        yield


class Both:
    """An API that answers the calls about zoe on the side."""

    def __init__(self, api):
        self.api, self.others = api, Api(*[[X("Yes.")]] * 20)

    def __call__(self, request, *rest):
        return (self.others if b"Is " in request.content and b"a person?" in request.content else self.api)(
            request, *rest)


@pytest.mark.parametrize("way", WAYS)
def test_names_stay_when_the_window_moves_with_each_message(way):
    """Many apps send only the last messages. A value keeps its name as long
    as the model can know it, so its cache and its own thoughts stay right."""
    people = [f"{name}@example.com" for name in ("ann", "ben", "cid", "dan", "eve", "fay")]
    names = [f"<EMAIL_{i}>" for i in range(1, 7)]
    api, ward = OldApi(*[[T(f"This one is {name}."), X("Noted.")] for name in names[:5]],
                       [X("<EMAIL_1>, <EMAIL_5>, <EMAIL_6>")]), Ward()
    client = _client(ward, Both(api))
    messages: list = []
    for turn, person in enumerate(people):
        messages = [*messages[-4:], user(f"Write to {person}")]
        with _way(way, ward, client, turn):
            r = client.messages.create(model="claude-test", max_tokens=9, messages=messages)
        messages.append({"role": "assistant", "content": r.content})
    asked = [re.findall("Write to (<EMAIL_[0-9]+>)", json.dumps(b["messages"])) for b in api.bodies]
    assert asked == [names[max(0, i - 2):i + 1] for i in range(6)]
    # The first one was in no message any more. Nobody else has its name.
    assert r.content[0].text == "<EMAIL_1>, eve@example.com, fay@example.com"


@pytest.mark.parametrize("way", WAYS)
@pytest.mark.parametrize("name", FLOWS)
def test_a_conversation_goes_on_in_other_runs(name, way):
    """The newest models refuse the request when a name in it is not what it was."""
    first, answers, more = FLOWS[name]
    api, ward = Api(*answers), Ward()
    client = _client(ward, Both(api))
    messages = [user(first)]
    for k in range(len(answers)):
        with _way(way, ward, client, k):
            r = client.messages.create(model="claude-test", max_tokens=9, system="You help.", tools=TOOLS,
                                       messages=messages)
        messages += [{"role": "assistant", "content": r.content}, *more[k:k + 1]]
    api.check(len(answers))


@pytest.mark.parametrize("way", WAYS)
def test_a_value_that_only_the_models_answer_still_has(way):
    api, ward = OldApi([T("Hm."), X("I wrote to <EMAIL_1>.")], [X("To <EMAIL_1>, and now to <EMAIL_2>.")]), Ward()
    client = _client(ward, Both(api))
    with _way(way, ward, client, 0):
        r = client.messages.create(model="claude-test", max_tokens=9, messages=[user(f"Write to {EMAIL}")])
    assert r.content[1].text == f"I wrote to {EMAIL}."
    with _way(way, ward, client, 1):
        r = client.messages.create(model="claude-test", max_tokens=9, messages=[
            user("Go on"), {"role": "assistant", "content": r.content}, user("And to carol@example.com")])
    assert r.content[0].text == f"To {EMAIL}, and now to carol@example.com."


@pytest.mark.parametrize("way", WAYS)
def test_a_name_with_two_meanings_means_nobody(way):
    """An app puts two conversations together. In the thinking of each,
    <EMAIL_1> is another person."""
    api, ward = OldApi([T("It is <EMAIL_1>."), X("Ok.")], [T("It is <EMAIL_1>."), X("Ok.")],
                       lambda sent: [X("<EMAIL_1> " + " ".join(re.findall("to (<EMAIL_[0-9]+>)", str(sent))))]), Ward()
    client = _client(ward, Both(api))
    messages: list = []
    for turn, person in enumerate(("ann@example.com", "ben@example.com")):
        asked = user(f"Write to {person}")
        with _way(way, ward, client, turn):
            r = client.messages.create(model="claude-test", max_tokens=9, messages=[asked])
        messages += [asked, {"role": "assistant", "content": r.content}]
    with _way(way, ward, client, 2):
        r = client.messages.create(model="claude-test", max_tokens=9, messages=[*messages, user("Who was it?")])
    assert r.content[0].text == "<EMAIL_1> ann@example.com ben@example.com"


@pytest.mark.parametrize("way", WAYS)
def test_a_message_that_is_changed_later(way, monkeypatch):
    """The model did not see the first version, so the names are the same as
    in a process that knows nothing of it."""
    api, ward = Api([T(), X("Hi.")], [T(), X("Ok.")], *[[X("Ok.")]] * 2), Ward()
    client = _client(ward, Both(api))
    messages = [user(f"I am {EMAIL}")]
    texts = ["Write to ann@example.com", "Write to ben@example.com"]
    if "other" not in way:  # with other calls, another process gives other names
        texts.append(texts[-1])
    with _way(way, ward, client, 0):
        r = client.messages.create(model="claude-test", max_tokens=9, messages=messages)
    messages.append({"role": "assistant", "content": r.content})
    for text in texts:
        with _way(way, ward, client, 1):
            client.messages.create(model="claude-test", max_tokens=9, messages=[*messages, user(text)])
        if "ben" in text:
            another_process(monkeypatch)
    assert not api.errors and "Write to <EMAIL_2>" in json.dumps(api.bodies[2])
    assert all(body == api.bodies[2] for body in api.bodies[3:])


def test_two_messages_that_are_stored_as_one():
    """To the provider that is the same conversation."""
    api, ward = Api([T(), X("Fine.")], [T(), X("To <EMAIL_1>.")], [X("Bye.")]), Ward()
    client = _client(ward, api)
    first, second = X(f"I am {EMAIL}"), X(f"{EMAIL} writes to alice@example.com")
    messages = [{"role": "user", "content": [first]}, {"role": "user", "content": [second]}]
    for more in (user("To whom?"), user("Thanks"), None):
        r = client.messages.create(model="claude-test", max_tokens=9, messages=messages)
        if messages[1]["role"] == "user":
            messages = [{"role": "user", "content": [first, second]}]
        messages += [{"role": "assistant", "content": r.content}, *([more] if more else [])]
    api.check(3)


def test_history_kept_as_plain_data_and_with_moving_cache_marks():
    """Apps store the history as JSON, and mark the newest message for the
    cache on each request. The marks are not a change, and an old one must
    not come back (more than four are refused)."""
    first, answers, more = FLOWS["a value is recognized later"]
    api, ward = Api(*answers), Ward()
    client = _client(ward, api)
    history = [user(first)]
    with ward.run("test"):
        for k in range(len(answers)):
            messages = json.loads(json.dumps(history))
            messages[-1]["content"] = [{**b, "cache_control": {"type": "ephemeral"}}
                                       for b in _content(messages[-1])]
            r = client.messages.create(model="claude-test", max_tokens=9, messages=messages)
            history.append({"role": "assistant",
                            "content": [b.model_dump(exclude_none=True) for b in r.content]})
            history += more[k:k + 1]
    api.check(3)
    marks = [json.dumps(b).count("cache_control") for b in api.bodies]
    assert marks == [1, 1, 1]


def test_the_line_for_the_model_stays_where_it_was():
    first, answers, more = FLOWS["the first value comes from a tool"]
    api, ward = Api(*answers), Ward()
    client = _client(ward, api)
    messages = [user(first)]
    with ward.run("test"):
        for k in range(len(answers)):
            r = client.messages.create(model="claude-test", max_tokens=9, system="You help.",
                                       tools=TOOLS, messages=messages)
            messages += [{"role": "assistant", "content": r.content}, *more[k:k + 1]]
    assert [b["system"] for b in api.bodies] == ["You help."] * 3
    told = [[i for i, m in enumerate(b["messages"]) if "Copy each placeholder" in json.dumps(m)]
            for b in api.bodies]
    assert told == [[], [2], [2]]  # one text block behind the first result that has a placeholder
    block = api.bodies[2]["messages"][2]["content"]
    assert [b["type"] for b in block] == ["tool_result", "text"] and "<EMAIL_1>" in block[1]["text"]


def test_a_result_that_must_stand_alone_gets_no_text():
    """After a call from code that runs at the provider, the message may hold
    tool results only: a text in it is refused. The next message takes the
    line."""
    call = {**U("t1", id=42), "caller": {"type": "code_execution_20260120", "tool_id": "srv1"}}
    api = Api([T(), call], [T(), X("It is <EMAIL_1>.")], [X("Fine.")])
    ward = Ward()
    client = _client(ward, api)
    messages = [user("Look up customer 42.")]
    with ward.run("test"):
        for more in (result("t1", EMAIL), user("Thanks"), None):
            r = client.messages.create(model="claude-test", max_tokens=9, messages=messages)
            messages += [{"role": "assistant", "content": r.content}, *([more] if more else [])]
    api.check(3)
    kinds = [[b["type"] for b in _content(m)] for m in api.bodies[2]["messages"]]
    assert kinds[2] == ["tool_result"] and kinds[4] == ["text", "text"]


@pytest.mark.parametrize("stored", [False, True], ids=["SDK objects", "stored as JSON"])
def test_empty_arguments_of_a_call_are_kept(stored):
    """``{"cc": null}`` is not ``{}``: the check compares the arguments whole."""
    want = {"to": "<EMAIL_1>", "cc": None, "extra": {"note": None}, "all": [None, {"a": None}]}
    api, ward = Api([U("t1", **want)], [X("Done.")]), Ward()
    client = _client(ward, api)
    r = client.messages.create(model="claude-test", max_tokens=9, messages=[user(EMAIL)])
    assert r.content[0].input == {**want, "to": EMAIL}
    answer = [b.to_dict() for b in r.content] if stored else r.content
    client.messages.create(model="claude-test", max_tokens=9, messages=[
        user(EMAIL), {"role": "assistant", "content": answer}, result("t1", "sent")])
    assert api.bodies[1]["messages"][1]["content"][0]["input"] == want


@pytest.mark.parametrize("in_run", [True, False])
def test_a_placeholder_that_the_model_made_up(in_run):
    """No value gets its name later. The old answer would name that person."""
    api, ward = Api([X("Is <EMAIL_2> yours, too?"), T()], [X("Ok, <EMAIL_3> is hers.")]), Ward()
    client = _client(ward, api)
    messages = [user(f"I am {EMAIL}")]
    with ward.run("test") if in_run else contextlib.nullcontext():
        r = _ask(client, "create", model="claude-test", max_tokens=9, messages=messages)
        assert r.content[0].text == "Is <EMAIL_2> yours, too?"
        messages += [{"role": "assistant", "content": r.content}, user("No, my boss is alice@example.com")]
        r = _ask(client, "create", model="claude-test", max_tokens=9, messages=messages)
    assert r.content[0].text == "Ok, alice@example.com is hers."
    api.check(2)


def test_async_client():
    first, answers, more = FLOWS["thinking without the angle brackets"]
    api, ward = Api(*answers), Ward()
    client = _client(ward, api, anthropic.AsyncAnthropic)

    async def talk():
        messages = [user(first)]
        for k in range(len(answers)):
            r = await client.messages.create(model="claude-test", max_tokens=9, messages=messages)
            messages += [{"role": "assistant", "content": r.content}, *more[k:k + 1]]

    asyncio.run(talk())
    api.check(2)


@pytest.mark.parametrize("placeholders", [True, False], ids=["placeholders", "masks"])
def test_a_number_the_model_made_up_is_masked_on_the_span(placeholders):
    """It goes back to the provider, which wrote it. The span is not the
    provider."""
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    ward = Ward(tracer=provider.get_tracer("t"), placeholders=placeholders)
    api = Api([T("An SSN looks like 234-12-1235."), X("Hi")], [X("Fine.")])
    client = _client(ward, api)
    r = client.messages.create(model="claude-test", max_tokens=9, messages=[user("Hello")])
    client.messages.create(model="claude-test", max_tokens=9, messages=[
        user("Hello"), {"role": "assistant", "content": r.content}, user("How are you?")])
    api.check(2)
    assert "234-12-1235" in json.dumps(api.bodies[1])
    spans = json.dumps([dict(s.attributes) for s in exporter.get_finished_spans()])
    assert "An SSN looks like [PII]" in spans and "234-12-1235" not in spans


@pytest.mark.parametrize("data", [
    {"<EMAIL_1>": None}, {"cache_control": "<EMAIL_1>"},
    [{"type": "thinking", "thinking": "for <EMAIL_1>", "signature": "s"}],
], ids=["a field without a value", "a cache mark", "a thinking block"])
def test_a_value_in_what_is_no_change_to_a_message(data):
    """An app can leave out empty fields, cache marks and old thinking. But a
    value that was restored in one of them does not go back."""
    api, ward = Api([
        {"type": "mcp_tool_use", "id": "m", "name": "find", "server_name": "crm", "input": {}},
        {"type": "mcp_tool_result", "tool_use_id": "m", "is_error": False, "content": [{**X("done"), "data": data}]},
        T("I have it."), X("Hi")], [X("ok")]), Ward()
    client = _client(ward, api)
    with ward.run("test"):
        r = client.messages.create(model="claude-test", max_tokens=9, messages=[user(EMAIL)])
        content = [b.model_dump() for b in r.content]
        assert EMAIL in json.dumps(content[1])
        client.messages.create(model="claude-test", max_tokens=9, messages=[
            user(EMAIL), {"role": "assistant", "content": content}, user("go on")])
    api.check(2)
    assert not any(v in json.dumps(api.bodies) for v in RAW)


def test_thinking_that_the_app_wrote_is_redacted():
    """Only text that came from the provider with this signature goes back as
    it was. Anything else in a thinking block is read like all other text."""
    api, ward = Api([T("The mail is <EMAIL_1>."), X("ok")], [X("ok")]), Ward()
    client = _client(ward, api)
    with ward.run("test"):
        r = client.messages.create(model="claude-test", max_tokens=9, messages=[user(EMAIL)])
        thinking = r.content[0].model_dump()
        assert thinking["thinking"] == f"The mail is {EMAIL}."
        thinking["thinking"] += f" SSN {SSN}"
        with pytest.raises(anthropic.BadRequestError, match="cannot be modified"):
            client.messages.create(model="claude-test", max_tokens=9, messages=[
                user(EMAIL), {"role": "assistant", "content": [thinking, X("ok")]}, user("go on")])
    sent = json.dumps(api.bodies)
    assert not any(v in sent for v in RAW) and "SSN <SSN_1>" in sent
