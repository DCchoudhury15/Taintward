"""Offline tests for the CrewAI, LlamaIndex, Pydantic AI, Google ADK and
LiteLLM adapters (no API keys, no network).

Each framework runs for real with a scripted fake model, so the tests check
the framework's own call path, not only the wrapper. Each class is skipped
when its framework is not installed (pip install "taintward[crewai]" etc.).
They check that:

  * no raw value reaches the model request,
  * the model's answer and tool calls come back with real values,
  * an internal tool gets the reversible token, an external tool the mask,
    an ``allow`` argument the real value,
  * spans carry the destination and the violation flag and hold no raw value.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os

import pytest
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from taintward.sdk.integrations import Ward

SSN = "234-12-1234"
EMAIL = "alice.lee@example.com"
ASK = f"Look up SSN {SSN} and email {EMAIL} about it"
RAW = (SSN, EMAIL)

os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")
os.environ.setdefault("CREWAI_TRACING_ENABLED", "false")
os.environ.setdefault("PYDANTIC_AI_NO_BANNER", "1")


def _has(mod: str) -> bool:
    try:
        return importlib.util.find_spec(mod) is not None
    except ModuleNotFoundError:
        return False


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
    return Ward({"lookup": "internal",
                 "send_email": {"destination": "external", "allow": ["to"]}},
                tracer=tracer, llm_jurisdiction="us")


def no_raw(blob) -> bool:
    text = blob if isinstance(blob, str) else json.dumps(blob, default=str)
    return not any(r in text for r in RAW)


def spans(exporter, framework=None):
    out = []
    for s in exporter.get_finished_spans():
        a = dict(s.attributes or {})
        assert no_raw(a), f"raw value on span {s.name}"
        if framework is None or a.get("taintward.framework") == framework:
            out.append((s.name, a))
    return out


def check_spans(exporter, framework):
    got = spans(exporter, framework)
    llm = [a for n, a in got if a.get("taintward.destination") == "llm"]
    # CrewAI counts the tokens before it sends a request.
    assert {a["gen_ai.operation.name"] for a in llm} in ({"chat"}, {"chat", "count_tokens"})
    assert any(a.get("taintward.violation") for a in llm)
    by_tool = {a.get("gen_ai.tool.name"): a for _, a in got if a.get("gen_ai.tool.name")}
    assert by_tool["lookup"]["taintward.destination"] == "internal"
    assert not by_tool["lookup"].get("taintward.violation")
    assert by_tool["send_email"]["taintward.destination"] == "external"
    assert by_tool["send_email"]["taintward.violation"] is True


class Tools:
    """The two tools every framework test uses, recording what they got."""

    def __init__(self):
        self.got: dict = {}

    def lookup(self, ssn: str) -> str:
        """Look up a customer by SSN."""
        self.got["lookup"] = ssn
        return "customer 7 found"

    def send_email(self, to: str, body: str) -> str:
        """Send an email."""
        self.got["send_email"] = (to, body)
        return "sent"

    def check(self):
        token = self.got["lookup"]
        assert token != SSN and len(token) == len(SSN) and token[3] == "-"  # FF1 token
        to, body = self.got["send_email"]
        assert to == EMAIL                     # allow-listed
        assert SSN not in body and "[PII]" in body


# ---------------------------------------------------------------------------
# CrewAI
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not _has("crewai"), reason="crewai not installed")
class TestCrewAI:
    def _crew(self, ward, tools, script, sent):
        from crewai import Agent, Crew, Task
        from crewai.llms.base_llm import BaseLLM
        from crewai.tools import tool

        from taintward.sdk.integrations.crewai import protect_llm, wrap_tools

        class Scripted(BaseLLM):
            def call(self, messages, *a, **kw):
                sent.append(json.dumps(messages, default=str))
                return script[min(len(sent), len(script)) - 1]

            def supports_function_calling(self):
                return False

        lookup = tool("lookup")(tools.lookup)
        send_email = tool("send_email")(tools.send_email)
        agent = Agent(role="support", goal="help", backstory="b",
                      llm=protect_llm(Scripted(model="scripted"), ward=ward),
                      tools=wrap_tools([lookup, send_email], ward=ward))
        task = Task(description=ASK, expected_output="a short answer", agent=agent)
        return Crew(agents=[agent], tasks=[task])

    def test_crew_run(self, ward, otel):
        tools, sent = Tools(), []
        script = [
            'Thought: look up\nAction: lookup\nAction Input: {"ssn": "<SSN_1>"}',
            'Thought: email\nAction: send_email\nAction Input: '
            '{"to": "<EMAIL_1>", "body": "About SSN <SSN_1>"}',
            "Thought: done\nFinal Answer: emailed <EMAIL_1>",
        ]
        with ward.run():
            out = self._crew(ward, tools, script, sent).kickoff()
        assert all(no_raw(s) for s in sent)
        assert "<SSN_1>" in sent[0] and "placeholders" in sent[0]
        assert out.raw == f"emailed {EMAIL}"
        tools.check()
        check_spans(otel[1], "crewai")

    def test_wrap_keeps_tool_shape(self, ward):
        from crewai.tools import BaseTool, tool

        from taintward.sdk.integrations.crewai import wrap_tool
        t = tool("lookup")(Tools().lookup)
        w = wrap_tool(t, ward=ward)
        assert isinstance(w, BaseTool) and isinstance(w, type(t))
        assert w.name == t.name and w.description == t.description
        assert wrap_tool(w, ward=ward) is w
        assert type(t).__name__ != type(w).__name__  # the original is unchanged

    @staticmethod
    def _tool(kind, got):
        """A tool that notes what it gets."""
        from crewai.tools import BaseTool, tool
        if kind == "class":
            class Send(BaseTool):
                name: str = "send_email"
                description: str = "Send an email"

                def _run(self, to: str, body: str) -> str:
                    got.append((to, body))
                    return f"sent to {to}"
            return Send()

        @tool("send_email")
        def send_email(to: str, body: str) -> str:
            """Send an email"""
            got.append((to, body))
            return f"sent to {to}"

        @tool("send_email")
        async def asend_email(to: str, body: str) -> str:
            """Send an email"""
            await asyncio.sleep(0)
            got.append((to, body))
            return f"sent to {to}"
        return asend_email if kind == "async function" else send_email

    @pytest.mark.parametrize("kind", ["function", "async function", "class"])
    @pytest.mark.parametrize("way", ["run", "structured"])
    def test_every_way_to_call_a_tool_goes_through_the_gate(self, ward, otel, kind, way):
        """``run`` of a ``@tool`` function calls the function itself. CrewAI
        uses it for native tool calls, and the raw value reached the tool."""
        from taintward.sdk.integrations.crewai import wrap_tool
        got: list = []
        t = wrap_tool(self._tool(kind, got), ward=ward)
        args = {"to": EMAIL, "body": f"SSN {SSN}"}
        out = t.run(**args) if way == "run" else t.to_structured_tool().invoke(args)
        assert out == f"sent to {EMAIL}"
        assert got == [(EMAIL, "SSN [PII]")]
        tool_spans = [a for _, a in spans(otel[1], "crewai") if a.get("gen_ai.tool.name") == "send_email"]
        assert len(tool_spans) == 1 and "sent to" in str(tool_spans[0])

    @pytest.mark.parametrize("kind", ["anthropic", "openai", "dict"])
    @pytest.mark.parametrize("wrapped", [True, False], ids=["wrapped tools", "own tools"])
    def test_native_tool_calls_get_the_real_values(self, ward, otel, kind, wrapped):
        """With native function calling the answer is a list of tool calls."""
        from crewai import Agent, Crew, Task
        from crewai.llms.base_llm import BaseLLM

        from taintward.sdk.integrations.crewai import protect_llm, wrap_tools
        args = {"to": "<EMAIL_1>", "body": "SSN <SSN_1>"}
        if kind == "anthropic":
            from anthropic.types import ToolUseBlock
            call = ToolUseBlock(type="tool_use", id="t1", name="send_email", input=args)
        elif kind == "openai":
            from openai.types.chat import ChatCompletionMessageFunctionToolCall
            call = ChatCompletionMessageFunctionToolCall(id="t1", type="function", function={
                "name": "send_email", "arguments": json.dumps(args)})
        else:
            call = {"id": "t1", "function": {"name": "send_email", "arguments": json.dumps(args)}}
        sent, got = [], []

        class Scripted(BaseLLM):
            def call(self, messages, *a, **kw):
                sent.append(json.dumps(messages, default=str))
                return [call] if len(sent) == 1 else "emailed <EMAIL_1>"

            def supports_function_calling(self):
                return True
        tools = [self._tool("function", got)]
        agent = Agent(role="support", goal="help", backstory="b", tools=wrap_tools(tools, ward=ward) if wrapped else tools,
                      llm=protect_llm(Scripted(model="scripted"), ward=ward))
        with ward.run():
            out = Crew(agents=[agent], tasks=[Task(description=ASK, expected_output="short", agent=agent)]).kickoff()
        assert out.raw == f"emailed {EMAIL}"
        # A wrapped external tool gets what its policy allows.
        assert got == [(EMAIL, "SSN [PII]" if wrapped else f"SSN {SSN}")]
        assert len(sent) == 2 and all(no_raw(s) for s in sent)
        assert no_raw(repr(call))  # CrewAI's own object, which its events show
        requests = [(n, a) for n, a in spans(otel[1], "crewai") if a["taintward.destination"] == "llm"]
        assert {n for n, _ in requests} == {"count_tokens scripted", "chat scripted"}
        first, _ = (a for n, a in requests if n == "chat scripted")
        assert "send_email" in first["gen_ai.output.messages"] and "<EMAIL_1>" in first["gen_ai.output.messages"]

    @pytest.mark.parametrize("masks", [False, True], ids=["placeholders", "masks"])
    def test_files_of_a_message(self, ward, otel, masks):
        """CrewAI builds the content parts from its file objects inside
        ``call``: the model class needs the objects, not dicts. A text file is
        read like text, any other file is passed on."""
        files = pytest.importorskip("crewai_files")
        from crewai.llms.base_llm import BaseLLM

        from taintward.sdk.integrations.crewai import protect_llm
        sent = []

        class Scripted(BaseLLM):
            def call(self, messages, *a, **kw):
                sent.append(messages)
                return "the file is about <EMAIL_1>"
        csv = files.TextFile(source=files.FileBytes(data=f"mail,ssn\n{EMAIL},{SSN}\n".encode(), filename="a.csv"))
        plain = files.File(source=b"nothing in here")
        image = files.ImageFile(source=b"\x89PNG\r\n\x1a\n" + SSN.encode())
        there = files.TextFile(source="https://files.example.com/notes.txt")
        given = {"customers": csv, "plain": plain, "photo": image, "there": there}
        messages = [{"role": "user", "content": "Read the files", "files": given}]
        if masks:
            ward = Ward(tracer=otel[0], placeholders=False)
        llm = protect_llm(Scripted(model="scripted"), ward=ward)
        for _ in range(2):  # CrewAI sends the same messages again in each step
            out = llm.call(messages)
        assert out == ("the file is about <EMAIL_1>" if masks else f"the file is about {EMAIL}")
        for request in sent:
            got = next(m for m in request if m["role"] == "user")["files"]
            assert list(got) == list(given)
            assert all(got[k] is given[k] for k in ("plain", "photo", "there"))
            text = got["customers"].read_text()
            assert no_raw(text) and text.startswith("mail,ssn") and text.count("\n") == 2
            assert type(got["customers"]) is files.TextFile and got["customers"].filename == "a.csv"
            assert masks or "<EMAIL_1>,<SSN_1>" in text
        assert messages[0]["files"] is given and EMAIL in csv.read_text()  # the caller's own
        spans(otel[1])


# ---------------------------------------------------------------------------
# LlamaIndex
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not _has("llama_index.core"), reason="llama-index-core not installed")
class TestLlamaIndex:
    def _llm(self, script, sent):
        from llama_index.core.llms import (
            ChatMessage,
            ChatResponse,
            CompletionResponse,
            CustomLLM,
            LLMMetadata,
        )
        from llama_index.core.llms.callbacks import (
            llm_chat_callback,
            llm_completion_callback,
        )

        class Scripted(CustomLLM):
            @property
            def metadata(self):
                return LLMMetadata(model_name="scripted")

            @llm_chat_callback()
            def chat(self, messages, **kw):
                sent.append(json.dumps([m.model_dump(mode="json") for m in messages]))
                return ChatResponse(message=ChatMessage(role="assistant", content=script()))

            @llm_completion_callback()
            def complete(self, prompt, formatted=False, **kw):
                sent.append(prompt)
                return CompletionResponse(text=script())

            @llm_completion_callback()
            def stream_complete(self, prompt, formatted=False, **kw):
                sent.append(prompt)

                def gen():
                    text = ""
                    for piece in ("Mail <EMA", "IL_1> now"):
                        text += piece
                        yield CompletionResponse(text=text, delta=piece)
                return gen()

        return Scripted()

    def test_react_agent_run(self, ward, otel):
        from llama_index.core.agent.workflow import ReActAgent
        from llama_index.core.tools import FunctionTool

        from taintward.sdk.integrations.llamaindex import protect_llm, wrap_tools
        tools, sent = Tools(), []
        steps = iter([
            'Thought: look up.\nAction: lookup\nAction Input: {"ssn": "<SSN_1>"}',
            'Thought: email.\nAction: send_email\nAction Input: '
            '{"to": "<EMAIL_1>", "body": "About SSN <SSN_1>"}',
            "Thought: I can answer without using any more tools.\nAnswer: emailed <EMAIL_1>",
        ])
        llm = protect_llm(self._llm(lambda: next(steps), sent), ward=ward)
        agent = ReActAgent(tools=wrap_tools([FunctionTool.from_defaults(tools.lookup),
                                             FunctionTool.from_defaults(tools.send_email)],
                                            ward=ward), llm=llm, streaming=False)

        async def go():
            with ward.run():
                return await agent.run(user_msg=ASK)
        out = asyncio.run(go())
        assert all(no_raw(s) for s in sent)
        assert str(out) == f"emailed {EMAIL}"
        tools.check()
        check_spans(otel[1], "llamaindex")

    def test_chat_and_stream_are_restored_once(self, ward, otel):
        from llama_index.core.llms import ChatMessage

        from taintward.sdk.integrations.llamaindex import protect_llm
        sent = []
        llm = protect_llm(self._llm(lambda: "To <EMAIL_1> re <SSN_1>", sent), ward=ward)
        with ward.run():
            r = llm.chat([ChatMessage(role="user", content=ASK)])
            last = list(llm.stream_complete(f"to {EMAIL}"))[-1]
        assert r.message.content == f"To {EMAIL} re {SSN}"
        assert last.text == f"Mail {EMAIL} now"
        assert all(no_raw(s) for s in sent)
        # CustomLLM.chat calls complete: still one llm span per request
        assert len([n for n, a in spans(otel[1], "llamaindex")]) == 2

    def test_messages_and_prompt_given_by_name(self, ward, otel):
        """LlamaIndex's tool-calling helpers (and FunctionAgent on top of
        them) call ``llm.astream_chat(messages=...)``, by name. The wrapper
        took the value by position only, so the documented FunctionAgent
        example raised TypeError with a real model."""
        import asyncio

        from llama_index.core.llms import ChatMessage

        from taintward.sdk.integrations.llamaindex import protect_llm
        sent = []
        llm = protect_llm(self._llm(lambda: "To <EMAIL_1> re <SSN_1>", sent), ward=ward)
        msgs = [ChatMessage(role="user", content=ASK)]

        async def by_name():
            r = await llm.achat(messages=msgs)
            last = None
            async for last in await llm.astream_chat(messages=msgs):
                pass
            return r, last

        with ward.run():
            r1 = llm.chat(messages=msgs)
            r2 = llm.complete(prompt=f"to {EMAIL}")
            last = list(llm.stream_complete(prompt=f"to {EMAIL}"))[-1]
            r3, alast = asyncio.run(by_name())
        assert r1.message.content == r3.message.content == f"To {EMAIL} re {SSN}"
        assert r2.text == f"To {EMAIL} re {SSN}"
        assert last.text == f"Mail {EMAIL} now"
        assert alast is not None and EMAIL in alast.message.content
        assert sent and all(no_raw(s) for s in sent)
        with pytest.raises(TypeError):
            llm.chat()

    def test_stream_deltas_restore_a_split_placeholder(self, ward, otel):
        from taintward.sdk.integrations.llamaindex import protect_llm
        llm = protect_llm(self._llm(lambda: "", []), ward=ward)
        with ward.run():
            chunks = list(llm.stream_complete(f"to {EMAIL}"))
        assert "".join(c.delta for c in chunks) == f"Mail {EMAIL} now"
        assert chunks[-1].text == f"Mail {EMAIL} now"
        (a,) = [a for _, a in spans(otel[1], "llamaindex")]
        assert a["gen_ai.output.messages"] == '"Mail <EMAIL_1> now"'  # placeholder version

    def test_context_param_passes_through(self, ward):
        from llama_index.core.tools import FunctionTool

        from taintward.sdk.integrations.llamaindex import wrap_tool
        marker = object()
        seen = {}

        def lookup(ctx, ssn: str) -> str:
            """Look up."""
            seen["ctx"], seen["ssn"] = ctx, ssn
            return "ok"
        t = FunctionTool.from_defaults(lookup)
        t.ctx_param_name = "ctx"
        with ward.run():
            wrap_tool(t, ward=ward).call(ctx=marker, ssn=SSN)
        assert seen["ctx"] is marker and seen["ssn"] != SSN


# ---------------------------------------------------------------------------
# Pydantic AI
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not _has("pydantic_ai"), reason="pydantic-ai not installed")
class TestPydanticAI:
    def _model(self, sent):
        from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart
        from pydantic_ai.models.function import FunctionModel

        def fn(messages, info):
            sent.append(repr(messages))
            if len(sent) == 1:
                return ModelResponse(parts=[
                    ToolCallPart("lookup", {"ssn": "<SSN_1>"}),
                    ToolCallPart("send_email",
                                 '{"to": "<EMAIL_1>", "body": "About SSN <SSN_1>"}'),
                ])
            return ModelResponse(parts=[TextPart("Emailed <EMAIL_1>.")])
        return FunctionModel(fn)

    def test_agent_run(self, ward, otel):
        from pydantic_ai import Agent

        from taintward.sdk.integrations.pydanticai import protect_model, wrap_tools
        tools, sent = Tools(), []
        agent = Agent(protect_model(self._model(sent), ward=ward),
                      toolsets=[wrap_tools([tools.lookup, tools.send_email], ward=ward)])
        with ward.run():
            r = agent.run_sync(ASK, instructions="Be brief.")
        assert all(no_raw(s) for s in sent)
        assert "placeholders" in sent[0] and "Be brief." in sent[0]
        assert r.output == f"Emailed {EMAIL}."
        tools.check()
        check_spans(otel[1], "pydantic-ai")
        # the history keeps real values; the next request redacts them again
        assert EMAIL in repr(r.all_messages())

    def test_run_stream_is_restored(self, ward, otel, caplog):
        from pydantic_ai import Agent
        from pydantic_ai.models.function import DeltaToolCall, FunctionModel

        from taintward.sdk.integrations.pydanticai import protect_model, wrap_tools
        tools, sent = Tools(), []

        async def stream_fn(messages, info):
            sent.append(repr(messages))
            if len(sent) == 1:
                yield {0: DeltaToolCall(name="lookup", json_args='{"ssn": "<SS')}
                yield {0: DeltaToolCall(json_args='N_1>"}')}
                yield {1: DeltaToolCall(name="send_email",
                                        json_args='{"to": "<EMAIL_1>", "body": "SSN <SSN_1>"}')}
                return
            for piece in ["Mailed <EMA", "IL_1", "> about SS", "N_1 today"]:
                yield piece

        agent = Agent(protect_model(FunctionModel(stream_function=stream_fn), ward=ward),
                      toolsets=[wrap_tools([tools.lookup, tools.send_email], ward=ward)])

        async def go():
            with ward.run():
                async with agent.run_stream(ASK) as r:
                    deltas = [t async for t in r.stream_text(delta=True)]
                return deltas, await r.get_output(), r.all_messages()
        deltas, output, history = asyncio.run(go())
        # the span is entered and left in its own context, whatever task ends the stream
        assert not [r for r in caplog.records if "Failed to detach context" in r.getMessage()]
        want = f"Mailed {EMAIL} about {SSN} today"
        assert "".join(deltas) == want and output == want
        assert all(no_raw(s) for s in sent)
        tools.check()
        assert EMAIL in repr(history)  # real values; the next request redacts them again
        llm = [a for _, a in spans(otel[1], "pydantic-ai")
               if a.get("taintward.destination") == "llm"]
        assert len(llm) == 2 and "Mailed <EMAIL_1> about SSN_1 today" in llm[1][
            "gen_ai.output.messages"]

    @pytest.mark.parametrize("streamed", [False, True])
    def test_tool_arguments_stay_as_written(self, ward, streamed):
        """Arguments as a server sends them: "<" as \\u003c, no spaces, 1.10."""
        from pydantic_ai.messages import (
            ModelRequest,
            ModelResponse,
            ToolCallPart,
            UserPromptPart,
        )
        from pydantic_ai.models import ModelRequestParameters
        from pydantic_ai.models.function import DeltaToolCall, FunctionModel

        from taintward.sdk.integrations.pydanticai import protect_model
        args = r'{"url":"https://ok.example/","ssn":"\u003cSSN_1\u003e","price":1.10}'

        def answer(messages, info):
            return ModelResponse(parts=[ToolCallPart("lookup", args)])

        async def stream(messages, info):
            yield {0: DeltaToolCall(name="lookup", json_args=args[:45])}
            yield {0: DeltaToolCall(json_args=args[45:])}

        async def go():
            model = protect_model(FunctionModel(answer, stream_function=stream), ward=ward)
            ask = [ModelRequest(parts=[UserPromptPart(content=ASK)])]
            with ward.run():
                if not streamed:
                    return await model.request(ask, None, ModelRequestParameters())
                async with model.request_stream(ask, None, ModelRequestParameters()) as r:
                    async for _ in r:
                        pass
                    return r.get()
        (part,) = asyncio.run(go()).parts
        assert part.args == '{"url":"https://ok.example/","ssn":"' + SSN + '","price":1.10}'

    def test_placeholders_off_sends_masks(self, otel):
        from pydantic_ai import Agent

        from taintward.sdk.integrations.pydanticai import protect_model
        sent = []
        ward = Ward(tracer=otel[0], placeholders=False)
        with ward.run():
            Agent(protect_model(self._model(sent), ward=ward)).run_sync(ASK)
        assert no_raw(sent[0]) and "[PII]" in sent[0] and "<SSN_1>" not in sent[0]


# ---------------------------------------------------------------------------
# Google ADK
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not _has("google.adk"), reason="google-adk not installed")
class TestGoogleADK:
    def _run(self, agent, ward, text):
        from google.adk.runners import InMemoryRunner
        from google.genai import types

        async def go():
            runner = InMemoryRunner(agent=agent, app_name="t")
            s = await runner.session_service.create_session(app_name="t", user_id="u")
            out = []
            with ward.run():
                async for ev in runner.run_async(
                        user_id="u", session_id=s.id,
                        new_message=types.Content(role="user", parts=[types.Part(text=text)])):
                    if ev.content and ev.content.parts:
                        out += [p.text for p in ev.content.parts if p.text]
            return out
        return asyncio.run(go())

    def _model(self, sent):
        from google.adk.models.base_llm import BaseLlm
        from google.adk.models.llm_response import LlmResponse
        from google.genai import types

        def call(name, args):
            return types.Part(function_call=types.FunctionCall(name=name, args=args))

        class Scripted(BaseLlm):
            model: str = "scripted"

            async def generate_content_async(self, llm_request, stream=False):
                sent.append(llm_request.model_dump_json(exclude={"tools_dict"}))
                if len(sent) == 1:
                    parts = [call("lookup", {"ssn": "<SSN_1>"}),
                             call("send_email", {"to": "<EMAIL_1>", "body": "About SSN <SSN_1>"})]
                else:
                    parts = [types.Part(text="Emailed <EMAIL_1>.")]
                yield LlmResponse(content=types.Content(role="model", parts=parts))
        return Scripted()

    def test_runner(self, ward, otel):
        from google.adk.agents import LlmAgent

        from taintward.sdk.integrations.google_adk import protect_model, wrap_tools
        tools, sent = Tools(), []
        agent = LlmAgent(name="support", model=protect_model(self._model(sent), ward=ward),
                         instruction="Be brief.",
                         tools=wrap_tools([tools.lookup, tools.send_email], ward=ward))
        out = self._run(agent, ward, ASK)
        assert all(no_raw(s) for s in sent)
        assert "placeholders" in sent[0] and "Be brief." in sent[0]
        assert out[-1] == f"Emailed {EMAIL}."
        tools.check()
        check_spans(otel[1], "google-adk")

    def test_streamed_partials_restore_a_split_placeholder(self, ward, otel):
        from google.adk.models.base_llm import BaseLlm
        from google.adk.models.llm_request import LlmRequest
        from google.adk.models.llm_response import LlmResponse
        from google.genai import types

        from taintward.sdk.integrations.google_adk import protect_model

        pieces = ["Mailed <EMA", "IL_1> about <SS", "N_1> now"]

        class Streaming(BaseLlm):
            model: str = "scripted"

            async def generate_content_async(self, llm_request, stream=False):
                for p in pieces:
                    yield LlmResponse(content=types.Content(role="model",
                                                            parts=[types.Part(text=p)]),
                                      partial=True)
                yield LlmResponse(content=types.Content(
                    role="model", parts=[types.Part(text="".join(pieces))]))

        model = protect_model(Streaming(), ward=ward)
        request = LlmRequest(model="scripted", contents=[
            types.Content(role="user", parts=[types.Part(text=ASK)])])

        async def go():
            with ward.run():
                return [r async for r in model.generate_content_async(request, stream=True)]
        out = asyncio.run(go())
        partial = "".join(p.text for r in out if r.partial for p in r.content.parts if p.text)
        want = f"Mailed {EMAIL} about {SSN} now"
        assert partial == want
        assert out[-1].content.parts[0].text == want and not out[-1].partial

    def test_toolset_tools_are_wrapped(self, ward):
        from google.adk.tools import FunctionTool
        from google.adk.tools.base_toolset import BaseToolset

        from taintward.sdk.integrations._common import is_protected
        from taintward.sdk.integrations.google_adk import wrap_tools

        class Set(BaseToolset):
            async def get_tools(self, readonly_context=None):
                return [FunctionTool(Tools().lookup)]

            async def close(self):
                pass
        (wrapped,) = wrap_tools([Set()], ward=ward)
        assert isinstance(wrapped, Set)
        assert all(is_protected(t) for t in asyncio.run(wrapped.get_tools()))


# ---------------------------------------------------------------------------
# LiteLLM
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not _has("litellm"), reason="litellm not installed")
class TestLiteLLM:
    @pytest.fixture(autouse=True)
    def unpatched(self, monkeypatch):
        """What ``protect_litellm`` patches in the module is undone after the test."""
        import litellm
        for name in ("completion", "responses", "text_completion", "embedding"):
            for attr in (name, "a" + name):
                monkeypatch.setattr(litellm, attr, getattr(litellm, attr))

    @pytest.fixture
    def fake_litellm(self, monkeypatch):
        """The real litellm.completion with a fixed mock answer, recording the
        messages it was called with (and, in ``self.returned``, the objects
        LiteLLM returned). The patch is undone after the test."""
        import litellm
        sent = []
        self.returned = []
        real = litellm.completion
        real_async = litellm.acompletion

        def completion(*args, **kwargs):
            sent.append(json.dumps(kwargs.get("messages"), default=str))
            r = real(*args, **kwargs, mock_response="Sent to <EMAIL_1> re <SSN_1>.")
            self.returned.append(r)
            return r

        async def acompletion(*args, **kwargs):
            sent.append(json.dumps(kwargs.get("messages"), default=str))
            r = await real_async(*args, **kwargs, mock_response="ok <SSN_1>")
            self.returned.append(r)
            return r
        monkeypatch.setattr(litellm, "completion", completion)
        monkeypatch.setattr(litellm, "acompletion", acompletion)
        return litellm, sent

    def test_sdk_completion(self, ward, otel, fake_litellm):
        from taintward.sdk.integrations.litellm import protect_litellm
        litellm, sent = fake_litellm
        protect_litellm(ward=ward)
        protect_litellm(ward=ward)  # twice is fine
        with ward.run():
            r = litellm.completion("gpt-4o-mini", [{"role": "user", "content": ASK}])
            a = asyncio.run(litellm.acompletion(model="gpt-4o-mini",
                                                messages=[{"role": "user", "content": ASK}]))
        assert all(no_raw(s) for s in sent) and "<SSN_1>" in sent[0]
        assert r.choices[0].message.content == f"Sent to {EMAIL} re {SSN}."
        assert a.choices[0].message.content == f"ok {SSN}"
        llm = [a for _, a in spans(otel[1], "litellm")]
        assert len(llm) == 2 and all(a["taintward.violation"] for a in llm)

    def test_sdk_completion_leaves_litellm_object_unchanged(self, ward, fake_litellm):
        """LiteLLM's logging callbacks read the object it returned after the
        call (thread pool / logging worker): only the caller's copy is restored."""
        from taintward.sdk.integrations.litellm import protect_litellm
        litellm, _ = fake_litellm
        protect_litellm(ward=ward)
        with ward.run():
            r = litellm.completion("gpt-4o-mini", [{"role": "user", "content": ASK}])
            a = asyncio.run(litellm.acompletion(model="gpt-4o-mini",
                                                messages=[{"role": "user", "content": ASK}]))
        kept_r, kept_a = self.returned
        assert r is not kept_r and a is not kept_a
        assert r.choices[0].message.content == f"Sent to {EMAIL} re {SSN}."
        assert kept_r.choices[0].message.content == "Sent to <EMAIL_1> re <SSN_1>."
        assert kept_a.choices[0].message.content == "ok <SSN_1>"
        assert r._hidden_params == kept_r._hidden_params  # the copy keeps LiteLLM's extras

    @pytest.mark.parametrize("name", ["responses", "text_completion"])
    @pytest.mark.parametrize("stream", [False, True])
    def test_sdk_other_functions(self, ward, otel, name, stream):
        """``responses`` and ``text_completion`` were sent raw."""
        from litellm.types.llms.openai import OutputTextDeltaEvent, ResponsesAPIResponse
        from litellm.types.utils import TextCompletionResponse

        from taintward.sdk.integrations.litellm import protect_litellm
        sent, answer = [], "Sent to <EMAIL_1> re <SSN_1>."
        pieces = [answer[i:i + 5] for i in range(0, len(answer), 5)]

        def whole(text):
            if name == "text_completion":
                return TextCompletionResponse(id="x", model="m", choices=[
                    {"index": 0, "text": text, "finish_reason": None}])
            return ResponsesAPIResponse(id="r", created_at=1, output=[{
                "type": "message", "id": "m", "role": "assistant", "status": "completed",
                "content": [{"type": "output_text", "text": text, "annotations": []}]}])

        def piece(text):
            return whole(text) if name == "text_completion" else OutputTextDeltaEvent(
                type="response.output_text.delta", item_id="m", output_index=0, content_index=0, delta=text)

        def text_of(r):
            if name == "text_completion":
                return r.choices[0].text
            return r.delta if stream else r.output[0].content[0].text

        def call(**kwargs):
            sent.append(json.dumps(kwargs))
            return iter([piece(t) for t in pieces]) if kwargs.get("stream") else whole(answer)

        async def acall(**kwargs):
            r = call(**kwargs)
            if not kwargs.get("stream"):
                return r

            async def items():
                for x in r:
                    yield x
            return items()

        class Module:
            pass
        setattr(Module, name, staticmethod(call))
        setattr(Module, "a" + name, staticmethod(acall))
        protect_litellm(protect_litellm(Module, ward=ward), ward=ward)
        ask = {"model": "m", ("input" if name == "responses" else "prompt"): ASK, "user": EMAIL,
               **({"stream": True} if stream else {})}

        async def go():
            r = await getattr(Module, "a" + name)(**ask)
            return "".join([text_of(c) async for c in r]) if stream else text_of(r)
        r = getattr(Module, name)(**ask)
        want = f"Sent to {EMAIL} re {SSN}."
        assert ("".join(map(text_of, r)) if stream else text_of(r)) == want
        assert asyncio.run(go()) == want
        assert len(sent) == 2 and all(no_raw(s) and "<SSN_1>" in s for s in sent)
        assert len(spans(otel[1], "litellm")) == 2

    def test_sdk_a_call_inside_a_call_is_guarded_once(self, ward, otel, monkeypatch):
        """LiteLLM answers ``responses`` with ``completion`` for many models."""
        import litellm

        from taintward.sdk.integrations.litellm import protect_litellm
        sent, real = [], litellm.completion

        def completion(*args, **kwargs):
            sent.append(json.dumps(kwargs["messages"], default=str))
            return real(*args, **kwargs, mock_response="Sent to <EMAIL_1> re <SSN_1>.")
        monkeypatch.setattr(litellm, "completion", completion)
        protect_litellm(ward=ward)
        with ward.run():
            r = litellm.responses(input=ASK, model="anthropic/claude-test", api_key="t")
        assert r.output[0].content[0].text == f"Sent to {EMAIL} re {SSN}."
        assert len(sent) == 1 and no_raw(sent[0]) and sent[0].count("Copy each placeholder") == 1
        assert len(spans(otel[1], "litellm")) == 1

    def test_proxy_guardrail_round_trip(self, ward, otel):
        import litellm

        from taintward.sdk.integrations.litellm import TaintwardGuardrail
        g = TaintwardGuardrail(ward=ward, guardrail_name="taintward")
        data = {"model": "m", "messages": [{"role": "user", "content": ASK}]}
        data = asyncio.run(g.async_pre_call_hook(None, None, data, "acompletion"))
        assert no_raw(data["messages"]) and data["messages"][0]["role"] == "system"
        assert no_raw(data["metadata"])  # only an opaque request id
        resp = litellm.ModelResponse(choices=[{"message": {
            "role": "assistant", "content": "Done: <EMAIL_1>",
            "tool_calls": [{"id": "c1", "type": "function", "function": {
                "name": "send_email", "arguments": '{"to": "<EMAIL_1>"}'}}]}}])
        out = asyncio.run(g.async_post_call_success_hook(data, None, resp))
        msg = out.choices[0].message
        assert msg.content == f"Done: {EMAIL}"
        # the proxy logs its own object: it keeps the placeholders
        assert resp.choices[0].message.content == "Done: <EMAIL_1>"
        assert resp.choices[0].message.tool_calls[0].function.arguments == '{"to": "<EMAIL_1>"}'
        assert json.loads(msg.tool_calls[0].function.arguments) == {"to": EMAIL}
        assert g._pending == {}  # the map is dropped after the answer
        assert spans(otel[1], "litellm-proxy")

    def test_sdk_stream_is_restored(self, ward, otel, fake_litellm):
        from taintward.sdk.integrations.litellm import protect_litellm
        litellm, sent = fake_litellm
        protect_litellm(ward=ward)
        with ward.run():
            stream = litellm.completion("gpt-4o-mini", [{"role": "user", "content": ASK}],
                                        stream=True)
            text = "".join(c.choices[0].delta.content or "" for c in stream if c.choices)
        # the mock answer comes in 3 character chunks: "<SS", "N_1", "> i" ...
        assert text == f"Sent to {EMAIL} re {SSN}."
        assert all(no_raw(s) for s in sent)
        # LiteLLM keeps its own chunks for its logging callbacks: unchanged
        kept = "".join(c.choices[0].delta.content or "" for c in stream.chunks if c.choices)
        assert no_raw(kept) and "<SSN_1>" in kept
        (a,) = [a for _, a in spans(otel[1], "litellm")]
        assert "Sent to <EMAIL_1> re <SSN_1>." in a["gen_ai.output.messages"]

    def test_proxy_stream_round_trip(self, ward):
        from litellm.types.utils import ModelResponseStream

        from taintward.sdk.integrations.litellm import TaintwardGuardrail
        g = TaintwardGuardrail(ward=ward, guardrail_name="taintward")
        data = {"model": "m", "stream": True, "messages": [{"role": "user", "content": ASK}]}
        data = asyncio.run(g.async_pre_call_hook(None, None, data, "acompletion"))
        assert no_raw(data["messages"]) and "<SSN_1>" in json.dumps(data["messages"])

        def chunk(content=None, tool=None, finish=None):
            delta = {"content": content} if content is not None else {}
            if tool:
                delta["tool_calls"] = [tool]
            return ModelResponseStream(choices=[{"index": 0, "delta": delta,
                                                 "finish_reason": finish}])
        source = [chunk("Re <SS"), chunk("N_1> to <EMA"), chunk("IL_1> done"),
                  chunk(tool={"index": 0, "id": "t", "type": "function", "function": {
                      "name": "send_email", "arguments": '{"to": "<EMAIL'}}),
                  chunk(tool={"index": 0, "function": {"arguments": '_1>"}'}}),
                  chunk(finish="stop")]

        async def provider():
            for c in source:
                yield c

        async def client():
            text, args = "", ""
            async for c in g.async_post_call_streaming_iterator_hook(None, provider(), data):
                delta = c.choices[0].delta
                text += delta.content or ""
                args += "".join(t.function.arguments or "" for t in delta.tool_calls or [])
            return text, args
        text, args = asyncio.run(client())
        assert text == f"Re {SSN} to {EMAIL} done"
        assert json.loads(args) == {"to": EMAIL}
        assert g._pending == {}
        assert source[0].choices[0].delta.content == "Re <SS"  # the provider's chunk as it was

    # A JSON answer the app asked for: "<" written as \u003c, a link in the
    # string before the placeholder, and a number that must stay 1.10.
    JSON_ANSWER = r'{"url":"https://ok.example/","ssn":"\u003cSSN_1\u003e","price":1.10}'
    JSON_WANT = '{"url":"https://ok.example/","ssn":"' + SSN + '","price":1.10}'

    @pytest.mark.parametrize("stream", [False, True])
    def test_sdk_json_answer_stays_as_written(self, ward, monkeypatch, stream):
        import litellm

        from taintward.sdk.integrations.litellm import protect_litellm
        monkeypatch.setattr(litellm, "completion", litellm.completion)  # undone after the test
        protect_litellm(ward=ward)
        with ward.run():
            r = litellm.completion("gpt-4o-mini", [{"role": "user", "content": ASK}],
                                   response_format={"type": "json_object"}, stream=stream,
                                   mock_response=self.JSON_ANSWER)
            text = ("".join(c.choices[0].delta.content or "" for c in r if c.choices) if stream
                    else r.choices[0].message.content)
        assert text == self.JSON_WANT

    def test_proxy_json_answer_stays_as_written(self, ward):
        import litellm
        from litellm.types.utils import ModelResponseStream

        from taintward.sdk.integrations.litellm import TaintwardGuardrail
        g = TaintwardGuardrail(ward=ward, guardrail_name="taintward")

        async def ask(stream):
            data = await g.async_pre_call_hook(None, None, {
                "model": "m", "response_format": {"type": "json_object"},
                "messages": [{"role": "user", "content": ASK}]}, "acompletion")
            if not stream:
                resp = litellm.ModelResponse(choices=[{"message": {
                    "role": "assistant", "content": self.JSON_ANSWER}}])
                out = await g.async_post_call_success_hook(data, None, resp)
                return out.choices[0].message.content

            async def provider():
                for i in range(0, len(self.JSON_ANSWER), 7):
                    yield ModelResponseStream(choices=[{
                        "index": 0, "delta": {"content": self.JSON_ANSWER[i:i + 7]}}])
            return "".join([c.choices[0].delta.content or "" async for c in
                            g.async_post_call_streaming_iterator_hook(None, provider(), data)])
        assert asyncio.run(ask(False)) == self.JSON_WANT
        assert asyncio.run(ask(True)) == self.JSON_WANT

    def test_pending_maps_are_bounded(self, ward):
        from taintward.sdk.integrations.litellm import TaintwardGuardrail
        g = TaintwardGuardrail(ward=ward, guardrail_name="taintward", max_pending=2)
        for _ in range(5):
            asyncio.run(g.async_pre_call_hook(
                None, None, {"messages": [{"role": "user", "content": ASK}]}, "acompletion"))
        assert len(g._pending) == 2


# ---------------------------------------------------------------------------
# Tool arguments and tool results whose fields are named like protocol keys
# ("name", "id", "data"), and data in shapes other than one string
# ---------------------------------------------------------------------------

RECORD = {"name": EMAIL, "id": SSN, "data": f"ssn {SSN}"}


@pytest.mark.skipif(not _has("pydantic_ai"), reason="pydantic-ai not installed")
class TestPydanticAIShapes:
    def _sent(self, ward, messages):
        from pydantic_ai.messages import ModelResponse, TextPart
        from pydantic_ai.models import ModelRequestParameters
        from pydantic_ai.models.function import FunctionModel

        from taintward.sdk.integrations.pydanticai import protect_model
        got = []

        def answer(msgs, info):
            got.extend(msgs)
            return ModelResponse(parts=[TextPart("ok")])

        model = protect_model(FunctionModel(answer), ward=ward)

        async def go():
            with ward.run():
                await model.request(messages, None, ModelRequestParameters())
        asyncio.run(go())
        return got

    def test_tool_call_and_a_list_of_records_are_redacted(self, ward):
        from pydantic_ai.messages import (
            ModelRequest,
            ModelResponse,
            ToolCallPart,
            ToolReturnPart,
            UserPromptPart,
        )
        sent = self._sent(ward, [
            ModelRequest(parts=[UserPromptPart(content="find her")]),
            ModelResponse(parts=[ToolCallPart(tool_name="lookup", args=dict(RECORD),
                                              tool_call_id="c1")]),
            ModelRequest(parts=[ToolReturnPart(tool_name="lookup", content=[dict(RECORD)],
                                               tool_call_id="c1")]),
        ])
        assert no_raw(repr(sent))
        assert sent[1].parts[0].tool_name == "lookup"
        assert set(sent[1].parts[0].args) == set(RECORD)  # the field names are kept

    def test_text_next_to_an_image_is_redacted(self, ward):
        from pydantic_ai.messages import ImageUrl, ModelRequest, UserPromptPart
        image = ImageUrl(url="https://example.com/a.png")
        sent = self._sent(ward, [ModelRequest(parts=[
            UserPromptPart(content=[f"her SSN is {SSN}", image, f"mail {EMAIL}"])])])
        content = sent[0].parts[0].content
        assert no_raw(repr(content))
        assert content[1] is image and len(content) == 3


@pytest.mark.skipif(not _has("llama_index.core"), reason="llama-index not installed")
class TestLlamaIndexShapes:
    @staticmethod
    def _llm(ward, sent, chunks=()):
        """A protected LLM that notes what it gets. ``chunks``: what it streams."""
        from llama_index.core.base.llms.types import (
            ChatMessage,
            ChatResponse,
            LLMMetadata,
        )
        from llama_index.core.llms import CustomLLM

        from taintward.sdk.integrations.llamaindex import protect_llm

        class Scripted(CustomLLM):
            @property
            def metadata(self):
                return LLMMetadata(model_name="scripted")

            def chat(self, messages, **kw):
                sent.append(messages)
                return ChatResponse(message=ChatMessage(role="assistant", content="ok"))

            def stream_chat(self, messages, **kw):
                sent.append(messages)
                return iter(chunks)

            def complete(self, prompt, formatted=False, **kw):
                raise NotImplementedError

            def stream_complete(self, prompt, formatted=False, **kw):
                raise NotImplementedError
        return protect_llm(Scripted(), ward=ward)

    @pytest.mark.parametrize("placeholders", [True, False], ids=["placeholders", "masks"])
    def test_tool_call_arguments_are_redacted(self, placeholders):
        from llama_index.core.base.llms.types import (
            ChatMessage,
            TextBlock,
            ToolCallBlock,
        )
        msg = ChatMessage(role="assistant", blocks=[
            TextBlock(text="calling"),
            ToolCallBlock(tool_name="lookup", tool_kwargs=dict(RECORD), tool_call_id="c1")])
        sent = []
        self._llm(Ward(placeholders=placeholders), sent).chat([msg])
        out = sent[0][-1]
        assert no_raw(repr(sent))
        assert out.blocks[1].tool_name == "lookup"
        assert set(out.blocks[1].tool_kwargs) == set(RECORD)

    def test_a_stream_keeps_its_own_tool_calls(self, ward, otel):
        """An LLM class collects the pieces of a tool call in one object and
        puts it into every chunk. It must not find real values in there, and
        the pieces of a thought are restored like those of a text."""
        from llama_index.core.base.llms.types import (
            ChatMessage,
            ChatResponse,
            TextBlock,
            ThinkingBlock,
        )
        from pydantic import BaseModel

        class Function(BaseModel):
            name: str = "lookup"
            arguments: str = ""

        class Call(BaseModel):
            id: str = "c1"
            function: Function
        own, seen = Call(function=Function()), []

        def chunks():
            for piece in ('{"to": "<EMA', 'IL_1>", "ssn": ', '"<SSN_1>"}'):
                seen.append(own.function.arguments)
                own.function.arguments += piece
                yield ChatResponse(delta="", message=ChatMessage(
                    role="assistant", content="", additional_kwargs={"tool_calls": [own]}))
            thought = ""
            for piece in ("Ask <EMA", "IL_1> about", " it"):
                thought += piece
                yield ChatResponse(delta="", message=ChatMessage(
                    role="assistant", blocks=[ThinkingBlock(content=thought), TextBlock(text="")],
                    additional_kwargs={"tool_calls": [own], "thinking_delta": piece}))
        llm = self._llm(ward, [], chunks())
        with ward.run():
            out = list(llm.stream_chat([ChatMessage(role="user", content=ASK)]))
        call = out[-1].message.additional_kwargs["tool_calls"][0].function.arguments
        assert json.loads(call) == {"to": EMAIL, "ssn": SSN}
        assert no_raw(seen) and own.function.arguments == '{"to": "<EMAIL_1>", "ssn": "<SSN_1>"}'
        assert "".join(r.message.additional_kwargs.get("thinking_delta") or "" for r in out) == f"Ask {EMAIL} about it"
        assert out[-1].message.blocks[0].content == f"Ask {EMAIL} about it"
        spans(otel[1])  # no raw value on them


@pytest.mark.skipif(not _has("google.adk"), reason="google-adk not installed")
class TestGoogleADKShapes:
    def test_function_parts_and_a_content_system_instruction_are_redacted(self, ward):
        from google.adk.models.base_llm import BaseLlm
        from google.adk.models.llm_request import LlmRequest
        from google.adk.models.llm_response import LlmResponse
        from google.genai import types

        from taintward.sdk.integrations.google_adk import protect_model
        sent = []

        class Scripted(BaseLlm):
            model: str = "scripted"

            async def generate_content_async(self, llm_request, stream=False):
                sent.append(llm_request.model_dump_json(exclude={"tools_dict"}))
                yield LlmResponse(content=types.Content(role="model",
                                                        parts=[types.Part(text="ok")]))

        request = LlmRequest(
            model="scripted",
            contents=[
                types.Content(role="user", parts=[types.Part(text="find her")]),
                types.Content(role="model", parts=[types.Part(
                    function_call=types.FunctionCall(name="lookup", args=dict(RECORD)))]),
                types.Content(role="user", parts=[types.Part(
                    function_response=types.FunctionResponse(name="lookup",
                                                             response=dict(RECORD)))]),
            ],
            config=types.GenerateContentConfig(system_instruction=types.Content(
                parts=[types.Part(text=f"The customer's SSN is {SSN}.")])))
        model = protect_model(Scripted(), ward=ward)

        async def go():
            with ward.run():
                return [r async for r in model.generate_content_async(request)]
        asyncio.run(go())
        assert no_raw(sent[0])
        body = json.loads(sent[0])
        call = body["contents"][1]["parts"][0]["function_call"]
        assert call["name"] == "lookup" and set(call["args"]) == set(RECORD)
        assert "The customer's SSN is" in sent[0]  # the rest of the instruction is kept

    @staticmethod
    def _stream(ward, responses, **config):
        """What an app gets when the model streams these responses."""
        from google.adk.models.base_llm import BaseLlm
        from google.adk.models.llm_request import LlmRequest
        from google.genai import types

        from taintward.sdk.integrations.google_adk import protect_model

        class Scripted(BaseLlm):
            model: str = "scripted"

            async def generate_content_async(self, llm_request, stream=False):
                for r in responses:
                    yield r

        async def go():
            request = LlmRequest(model="scripted", config=types.GenerateContentConfig(**config), contents=[
                types.Content(role="user", parts=[types.Part(text=ASK)])])
            return [r async for r in protect_model(Scripted(), ward=ward).generate_content_async(request, stream=True)]
        return asyncio.run(go())

    def test_call_arguments_that_come_in_pieces(self, ward):
        from google.adk.models.llm_response import LlmResponse
        from google.genai import types

        def piece(path, text, more):
            return LlmResponse(partial=True, content=types.Content(role="model", parts=[types.Part(
                function_call=types.FunctionCall(id="c1", name="send", will_continue=True, partial_args=[
                    types.PartialArg(json_path=path, string_value=text, will_continue=more)]))]))
        pieces = [piece("$.to", "<EMA", True), piece("$.to", "IL_1>", True), piece("$.to", "", False),
                  piece("$.body", "SSN <SS", True), piece("$.body", "N_1", True), piece("$.body", ">", False)]
        whole = LlmResponse(content=types.Content(role="model", parts=[types.Part(function_call=types.FunctionCall(
            id="c1", name="send", args={"to": "<EMAIL_1>", "body": "SSN <SSN_1>"}))]))
        out = self._stream(ward, [*pieces, whole])
        got = {}
        for r in out[:-1]:
            for arg in r.content.parts[0].function_call.partial_args:
                got[arg.json_path] = got.get(arg.json_path, "") + arg.string_value
        want = {"to": EMAIL, "body": f"SSN {SSN}"}
        assert got == {f"$.{k}": v for k, v in want.items()}
        assert out[-1].content.parts[0].function_call.args == want
        assert no_raw(repr(pieces))  # the model's own objects

    @pytest.mark.parametrize("config", [
        {"response_mime_type": "application/json"}, {"response_schema": {"type": "OBJECT"}},
        {"response_json_schema": {"type": "object"}}], ids=lambda c: next(iter(c)))
    def test_a_json_answer_in_a_stream_stays_json(self, ward, config):
        from google.adk.models.llm_response import LlmResponse
        from google.genai import types
        value, says = 'Bob "B" \\ Lee\n2', '{"url":"https://ok.example/","who":"<PERSON_1>"}'

        def text(t, partial):
            return LlmResponse(partial=partial, content=types.Content(role="model", parts=[types.Part(text=t)]))
        with ward.run():
            assert ward.llm_placeholder_map().placeholder_for(value, "PERSON") == "<PERSON_1>"
            out = self._stream(ward, [*(text(says[i:i + 5], True) for i in range(0, len(says), 5)),
                                      text(says, False)], **config)
        for got in ("".join(r.content.parts[0].text for r in out[:-1]), out[-1].content.parts[0].text):
            assert json.loads(got) == {"url": "https://ok.example/", "who": value}
