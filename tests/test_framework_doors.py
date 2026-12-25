"""Every way that a framework has to send a text to a model.

The protected models override the methods that ask for an answer. The classes of
the frameworks have more: they count tokens, ask for a structured answer with a
request of their own, write a summary, prepare a batch. These tests use each of
them on a protected model, with the real framework and the real SDKs, on a fake
network (``tests/wire.py``). No request may have a real value in it, and what
the application gets has the real values again."""

from __future__ import annotations

import asyncio
import copy
import functools
import importlib.util
import inspect
import json
import operator
import os
import re

import pytest
from pydantic import BaseModel

from taintward.sdk.integrations import Ward
from tests.wire import BOB, SSN, pydantic_ai_openai, wire  # noqa: F401

os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")
os.environ.setdefault("CREWAI_TRACING_ENABLED", "false")
os.environ.setdefault("PYDANTIC_AI_NO_BANNER", "1")
os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")

TEXT = f"My number is {SSN} and my mail is {BOB}."


class Answer(BaseModel):
    """The number of a person."""

    ssn: str


def _has(mod: str) -> bool:
    try:
        return importlib.util.find_spec(mod) is not None
    except ModuleNotFoundError:
        return False


def needs(mod: str):
    return pytest.mark.skipif(not _has(mod), reason=f"{mod} is not installed")


@pytest.fixture
def ward():
    return Ward({"lookup": "internal"})


def done(make):
    """What ``make()`` gives: of an async call its answer, of a stream a list."""
    async def read(out):
        if inspect.isawaitable(out):
            out = await out
        return [x async for x in out] if hasattr(out, "__aiter__") else out
    out = make()
    if hasattr(out, "__next__") and not inspect.iscoroutine(out):
        return list(out)
    return asyncio.run(read(out)) if inspect.isawaitable(out) or hasattr(out, "__aiter__") else out


def methods(cls) -> set[str]:
    """The public methods of a framework's class, without those of pydantic."""
    out = set()
    for name in dir(cls):
        owner = next((c for c in cls.__mro__ if name in vars(c)), object)
        if not name.startswith("_") and callable(getattr(cls, name, None)) and not owner.__module__.startswith(
                ("builtins", "abc", "typing", "pydantic.")):
            out.add(name)
    return out


# --- CrewAI ------------------------------------------------------------------


def _no_client(llm) -> str | None:
    """CrewAI makes a client of its own for these answers. For Gemini that
    needs a package that Google has replaced."""
    from crewai.utilities.internal_instructor import InternalInstructor
    try:
        InternalInstructor(content="", model=Answer, llm=llm)
    except Exception as e:  # noqa: BLE001 - an error of the library behind it
        return str(e)
    return None


@needs("crewai")
class TestCrewAI:
    @pytest.fixture(params=["openai/gpt-4o", "anthropic/claude-opus-4-8", "gemini/gemini-2.5-flash"])
    def llm(self, request, wire, ward):  # noqa: F811
        from crewai import LLM

        from taintward.sdk.integrations.crewai import protect_llm
        return protect_llm(LLM(model=request.param), ward=ward)

    @pytest.mark.parametrize("task, field", [
        ({}, "raw"), ({"output_json": Answer}, "json_dict"), ({"output_pydantic": Answer}, "pydantic")],
        ids=["text", "json", "pydantic"])
    def test_a_crew(self, llm, wire, ward, task, field):  # noqa: F811
        from crewai import Agent, Crew, Task
        from crewai.tools import tool

        from taintward.sdk.integrations.crewai import wrap_tools

        @tool("lookup")
        def lookup(who: str) -> str:
            """Look up the number of a person."""
            return f"{who} has number {SSN}. " + "It is an old one. " * 20

        agent = Agent(role="clerk", goal="answer", backstory="You work here.",
                      tools=wrap_tools([lookup], ward=ward), llm=llm, verbose=False)
        job = Task(description=f"Find the number of {BOB}", expected_output="the number", agent=agent, **task)
        out = Crew(agents=[agent], tasks=[job], verbose=False).kickoff()
        assert wire.raw() == []
        assert SSN in str(getattr(out, field)) or field == "json_dict" and _no_client(llm)
        assert any("tokens" in path.lower() for path in wire.paths())  # it has counted some

    def test_token_counts(self, llm, wire):  # noqa: F811
        talk = [{"role": "system", "content": f"You help {BOB}."}, {"role": "user", "content": TEXT}]
        assert llm.get_input_tokens_count(TEXT) == 9
        assert llm.is_tool_result_overflowing_threshold(TEXT * 30) == (False, 9)
        assert llm.get_input_tokens_count(talk) == (17 if "gemini" in llm.model else 9)  # it counts letters
        assert llm.is_context_window_overflowing_threshold(talk) is False
        assert len(wire.sent) == (2 if "gemini" in llm.model else 4) and wire.raw() == []
        assert all("<SSN_1>" in body for _, body in wire.sent)
        assert talk[1]["content"] == TEXT  # the application's own list

    def test_a_summary_of_the_messages(self, llm, wire):  # noqa: F811
        talk = [{"role": "user", "content": TEXT}, {"role": "assistant", "content": f"I will write to {BOB}."},
                {"role": "user", "content": f"Is {SSN} right?"}]
        llm.summarize_messages(talk, [], verbose=False)
        assert wire.sent and wire.raw() == []
        assert SSN in str(talk) and "<SSN" not in str(talk)

    def test_a_streamed_answer(self, llm, wire):  # noqa: F811
        stream = llm.stream_events(TEXT)
        for _ in stream:
            pass
        assert wire.sent and wire.raw() == []
        assert SSN in str(stream.result)

    @pytest.mark.parametrize("way", ["to_json", "ato_json", "to_pydantic", "ato_pydantic"])
    def test_a_converter(self, llm, wire, way):  # noqa: F811
        from crewai.utilities.converter import Converter
        if "json" in way and (error := _no_client(llm)):
            pytest.skip(error)
        out = done(getattr(Converter(llm=llm, text=TEXT, model=Answer, instructions="Fill it in."), way))
        assert wire.sent and wire.raw() == []
        assert (json.loads(out) if isinstance(out, str) else out.model_dump()) == {"ssn": SSN}

    def test_a_client_of_its_own(self, llm, wire):  # noqa: F811
        """For some structured answers CrewAI makes a new client from the
        settings of the LLM."""
        from crewai.utilities.internal_instructor import InternalInstructor
        if error := _no_client(llm):
            pytest.skip(error)
        ask = InternalInstructor(content=TEXT, model=Answer, llm=llm)
        assert ask.to_pydantic() == Answer(ssn=SSN)
        assert json.loads(ask.to_json()) == {"ssn": SSN}
        assert ask.to_pydantic_with_completion()[0] == Answer(ssn=SSN)
        assert len(wire.sent) == 3 and wire.raw() == []

    @pytest.mark.parametrize("by_name", [True, False])
    @pytest.mark.parametrize("way", ["call", "acall"])
    def test_functions_that_run_inside_a_call(self, ward, way, by_name):
        """The class for Bedrock sends their result to the model itself."""
        from crewai.llms.base_llm import BaseLLM

        from taintward.sdk.integrations.crewai import protect_llm
        got, sent = [], []

        class Own(BaseLLM):
            def call(self, messages, tools=None, callbacks=None, available_functions=None, **kwargs):
                sent.append(str(messages))
                sent.append(available_functions["lookup"](who="<EMAIL_1>"))
                return sent[-1]

            async def acall(self, messages, *args, **kwargs):
                return self.call(messages, *args, **kwargs)

        def lookup(who):
            got.append(who)
            return f"{who} has number {SSN}"
        ask, functions = getattr(protect_llm(Own(model="own"), ward=ward), way), {"lookup": lookup}
        out = done(lambda: ask(f"Ask {BOB}", available_functions=functions) if by_name
                   else ask(f"Ask {BOB}", None, None, functions))
        assert got == [BOB] and out == f"{BOB} has number {SSN}"
        assert sent[1] == "<EMAIL_1> has number <SSN_1>" and BOB not in sent[0]

    def test_a_function_that_asks_the_same_model(self, ward):
        """Its request is one of its own, not a part of the one on its way."""
        from crewai.llms.base_llm import BaseLLM

        from taintward.sdk.integrations.crewai import protect_llm
        sent = []

        class Own(BaseLLM):
            def call(self, messages, tools=None, callbacks=None, available_functions=None, **kwargs):
                sent.append(str(messages))
                return available_functions["lookup"]() if available_functions else "ok"

            def get_input_tokens_count(self, messages, *args, **kwargs):
                sent.append(str(messages))
                return 9

        def lookup():
            assert llm.get_input_tokens_count(TEXT) == 9
            return llm.call(TEXT)
        llm = protect_llm(Own(model="own"), ward=ward)
        assert llm.call("Look it up.", available_functions={"lookup": lookup}) == "ok"
        assert len(sent) == 3 and not any(value in str(sent) for value in (SSN, BOB))

    @pytest.mark.parametrize("way", ["call", "acall", "stream_events"])
    @pytest.mark.parametrize("name, api", [("openai", "completions"), ("openai", "responses"), ("azure", "responses")])
    def test_text_in_its_settings(self, ward, wire, name, api, way):  # noqa: F811
        from crewai import LLM

        from taintward.sdk.integrations.crewai import protect_llm
        given = {"instructions": TEXT} if api == "responses" else {}
        if name == "azure":  # it asks through an LLM object of its own
            pytest.importorskip("azure.ai.inference")
            given.update(endpoint="https://a.openai.azure.com", api_key="t")
        extra = {"user": BOB, "metadata": {"who": BOB}}
        llm = protect_llm(LLM(model=f"{name}/gpt-4o", api=api, additional_params=extra, **given), ward=ward)
        if way == "stream_events":
            stream = llm.stream_events(f"Is it {SSN}?")
            assert list(stream) and SSN in str(stream.result)
        else:
            assert SSN in done(lambda: getattr(llm, way)(f"Is it {SSN}?"))
        body, = wire.bodies("/responses" if api == "responses" else "/chat/completions")
        assert body["user"] == body["metadata"]["who"] == "<EMAIL_1>"
        assert bool(body.get("stream")) is (way == "stream_events")
        assert api != "responses" or "<SSN_1>" in body["instructions"]
        assert llm.get_input_tokens_count("Hi")  # sends the instructions, too
        assert wire.raw() == []
        assert extra == {"user": BOB, "metadata": {"who": BOB}} and llm.additional_params["user"] == BOB
        assert api != "responses" or llm.instructions == TEXT

    def test_an_llm_without_protection_is_left_alone(self, llm, wire):  # noqa: F811
        from crewai import LLM
        from crewai.utilities.internal_instructor import InternalInstructor
        plain = LLM(model="openai/gpt-4o")
        assert plain.get_input_tokens_count(TEXT) == 9
        InternalInstructor(content=TEXT, model=Answer, llm=plain).to_pydantic()
        assert len(wire.raw()) == 2

    def test_all_methods_are_known(self):
        """One that is new here needs a look: can it send a text?"""
        from crewai.llms.base_llm import BaseLLM
        assert methods(BaseLLM) == {
            "acall", "call", "get_input_tokens_count", "is_context_window_overflowing_threshold",
            "is_tool_result_overflowing_threshold", "stream_events", "summarize_messages",
            # send no text
            "format_text_content", "get_context_window_size", "get_file_uploader", "get_token_usage_summary",
            "model_post_init", "supports_multimodal", "supports_stop_words", "to_config_dict"}


# --- LangChain ---------------------------------------------------------------


def _langchain(name: str):
    if name.startswith("openai"):
        return pytest.importorskip("langchain_openai").ChatOpenAI(
            model="gpt-4o", max_retries=0, use_responses_api=name == "openai responses")
    if name == "anthropic":
        return pytest.importorskip("langchain_anthropic").ChatAnthropic(model="claude-opus-4-8", max_tokens=100)
    return pytest.importorskip("langchain_google_genai").ChatGoogleGenerativeAI(model="gemini-2.5-flash")


def _texts(result) -> str:
    return " ".join(f"{g.text} {g.message.content}" for one in result.generations for g in one)


async def _first(items):
    return [x async for x in items][0]


@needs("langchain_core")
class TestLangChain:
    @pytest.fixture(params=["openai", "openai responses", "anthropic", "google"])
    def model(self, request, wire, ward):  # noqa: F811
        from taintward.sdk.integrations.langchain import protect_chat_model
        return protect_chat_model(_langchain(request.param), ward=ward)

    @pytest.mark.parametrize("way", [
        "invoke", "ainvoke", "stream", "astream", "transform", "atransform", "batch", "abatch",
        "batch_as_completed", "abatch_as_completed", "generate", "agenerate", "generate_prompt",
        "agenerate_prompt", "bind", "with_retry", "map"])
    def test_an_answer(self, model, wire, way):  # noqa: F811
        from langchain_core.messages import HumanMessage
        from langchain_core.prompt_values import StringPromptValue
        talk, prompt = [HumanMessage(TEXT)], StringPromptValue(text=TEXT)

        def joined(chunks):
            return "".join(c if isinstance(c, str) else c.get("text", "") for chunk in chunks
                           for c in ([chunk.content] if isinstance(chunk.content, str) else chunk.content))

        async def pieces():
            yield TEXT
        ways = {
            "invoke": lambda: model.invoke(TEXT).content,
            "stream": lambda: joined(model.stream(talk)),
            "transform": lambda: joined(model.transform(iter([TEXT]))),
            "batch": lambda: model.batch([TEXT, talk])[1].content,
            "batch_as_completed": lambda: next(iter(model.batch_as_completed([TEXT])))[1].content,
            "generate": lambda: _texts(model.generate([talk, talk])),
            "agenerate": lambda: _texts(done(lambda: model.agenerate([talk, talk]))),
            "generate_prompt": lambda: _texts(model.generate_prompt([prompt])),
            "agenerate_prompt": lambda: _texts(done(lambda: model.agenerate_prompt([prompt]))),
            "ainvoke": lambda: done(lambda: model.ainvoke(TEXT)).content,
            "astream": lambda: joined(done(lambda: model.astream(talk))),
            "atransform": lambda: joined(done(lambda: model.atransform(pieces()))),
            "abatch": lambda: done(lambda: model.abatch([TEXT, talk]))[1].content,
            "abatch_as_completed": lambda: done(lambda: _first(model.abatch_as_completed([TEXT])))[1].content,
            "bind": lambda: model.bind(stop=["END"]).invoke(TEXT).content,
            "with_retry": lambda: model.with_retry().invoke(TEXT).content,
            "map": lambda: model.map().invoke([TEXT])[0].content,
        }
        out = str(ways[way]())
        assert wire.sent and wire.raw() == []
        assert SSN in out and BOB in out and "<SSN" not in out

    @pytest.mark.parametrize("method", ["function_calling", "json_schema", "json_mode"])
    @pytest.mark.parametrize("way", ["invoke", "ainvoke", "stream", "batch", "include_raw"])
    def test_a_structured_answer(self, model, wire, method, way):  # noqa: F811
        if method == "json_mode" and "Anthropic" in type(model).__name__:
            pytest.skip("this model has no JSON mode")
        ask = model.with_structured_output(Answer, method=method, include_raw=way == "include_raw")
        text = f"{TEXT} Answer in JSON."
        out = {"invoke": lambda: ask.invoke(text), "ainvoke": lambda: done(lambda: ask.ainvoke(text)),
               "stream": lambda: list(ask.stream(text))[-1], "batch": lambda: ask.batch([text])[0],
               "include_raw": lambda: ask.invoke(text)}[way]()
        assert wire.sent and wire.raw() == []
        if way == "include_raw":
            assert "<SSN" not in str(out["raw"])
            out = out["parsed"]
        assert out == Answer(ssn=SSN)

    @pytest.mark.parametrize("way", ["generate", "agenerate"])
    def test_callbacks_see_the_placeholders(self, model, wire, way):  # noqa: F811
        from langchain_core.callbacks import BaseCallbackHandler
        from langchain_core.messages import HumanMessage
        seen = []

        class Log(BaseCallbackHandler):
            def on_chat_model_start(self, serialized, messages, **kwargs):
                seen.append(str(messages))

            def on_llm_end(self, response, **kwargs):
                seen.append(str(response))
        done(lambda: getattr(model, way)([[HumanMessage(TEXT)]], callbacks=[Log()]))
        assert len(seen) == 2 and all("<SSN_1>" in s and SSN not in s for s in seen)

    def test_token_counts(self, model, wire):  # noqa: F811
        from langchain_core.messages import HumanMessage
        if "OpenAI" in type(model).__name__:
            pytest.skip("it counts without a request, with a file from the network")
        talk = [HumanMessage(TEXT)]
        assert model.get_num_tokens_from_messages(talk) == 9
        if "Google" in type(model).__name__:  # the others count one text without a request
            assert model.get_num_tokens(TEXT) == 9
            assert len(wire.sent) == 2
        assert wire.sent and wire.raw() == []
        assert talk[0].content == TEXT

    @pytest.mark.parametrize("way", ["invoke", "ainvoke", "stream", "astream", "generate", "agenerate",
                                     "stream_events"])
    @pytest.mark.parametrize("place", ["model", "call"])
    def test_text_in_the_settings(self, ward, wire, way, place):  # noqa: F811
        from langchain_core.messages import HumanMessage

        from taintward.sdk.integrations.langchain import protect_chat_model
        ChatOpenAI = pytest.importorskip("langchain_openai").ChatOpenAI
        texts = {"instructions": TEXT, "user": BOB, "extra_body": {"safety_identifier": BOB}}
        if place == "model":
            texts["metadata"] = {"who": BOB}
        model = ChatOpenAI(model="gpt-4o", use_responses_api=True, model_kwargs=texts if place == "model" else {})
        given = {} if place == "model" else texts
        talk = [HumanMessage(f"Is it {SSN}?")]
        model = protect_chat_model(model, ward=ward)
        if way == "stream_events":  # see below
            assert model.stream_events(talk, version="v3", **given).output
        else:
            out = done(lambda: getattr(model, way)([talk] if "generate" in way else talk, **given))
            assert SSN in str(functools.reduce(operator.add, out) if isinstance(out, list) else out)
        body = wire.bodies("/responses")[0]
        assert wire.raw() == [] and body["user"] == body["safety_identifier"] == "<EMAIL_1>"
        assert "<SSN_1>" in body["instructions"] and SSN in texts["instructions"]
        assert "metadata" not in texts or body["metadata"] == {"who": "<EMAIL_1>"}

    def test_a_stream_of_events(self, model, wire):  # noqa: F811
        """A beta of LangChain. Its events keep the placeholders."""
        async def ask():
            return await (await model.astream_events(TEXT, version="v3")).output
        for out in (model.stream_events(TEXT, version="v3").output, asyncio.run(ask())):
            assert "It is" in str(out.content)
        assert len(wire.sent) == 2 and wire.raw() == []

    def test_a_model_of_its_own(self, ward):
        """Its class has only the methods that LangChain needs."""
        from langchain_core.language_models import BaseChatModel
        from langchain_core.messages import AIMessage, HumanMessage
        from langchain_core.outputs import ChatGeneration, ChatResult

        from taintward.sdk.integrations.langchain import protect_chat_model
        seen = []

        class Own(BaseChatModel):
            @property
            def _llm_type(self):
                return "own"

            def _generate(self, messages, stop=None, run_manager=None, **kwargs):
                seen.append(str(messages))
                answer = AIMessage(content="It is <SSN_1>.")
                return ChatResult(generations=[ChatGeneration(message=answer)])

            def get_token_ids(self, text):
                seen.append(text)
                return [1] * 9
        model, talk = protect_chat_model(Own(), ward=ward), [HumanMessage(TEXT)]
        outs = [_texts(model.generate([talk])), _texts(done(lambda: model.agenerate([talk]))),
                model.invoke(TEXT).content, list(model.stream(TEXT))[0].content, model.batch([TEXT])[0].content]
        assert all(SSN in out for out in outs)
        assert model.get_num_tokens(TEXT) == 9 and len(model.get_token_ids(TEXT)) == 9
        assert model.get_num_tokens_from_messages(talk) == 9
        assert len(seen) == 8 and all("<SSN_1>" in s and SSN not in s for s in seen)

    def test_all_methods_are_known(self):
        """One that is new here needs a look: can it send a text?"""
        from langchain_core.language_models import BaseChatModel
        from langchain_core.runnables import Runnable
        assert methods(BaseChatModel) - methods(Runnable) == {
            "agenerate", "agenerate_prompt", "generate", "generate_prompt", "get_num_tokens",
            "get_num_tokens_from_messages", "get_token_ids", "bind_tools", "with_structured_output",
            # send no text
            "asdict", "configurable_alternatives", "configurable_fields", "dict", "get_lc_namespace",
            "is_lc_serializable", "lc_id", "model_post_init", "set_verbose", "to_json", "to_json_not_implemented"}

    @pytest.mark.parametrize("way", ["embed_query", "embed_documents", "aembed_query", "aembed_documents"])
    def test_embeddings(self, wire, ward, way):  # noqa: F811
        OpenAIEmbeddings = pytest.importorskip("langchain_openai").OpenAIEmbeddings
        model = OpenAIEmbeddings(model="text-embedding-3-small", check_embedding_ctx_length=False,
                                 model_kwargs={"user": BOB, "extra_body": {"safety_identifier": BOB}})
        protected = ward.protect_langchain_embeddings(model)
        done(lambda: getattr(protected, way)([TEXT] if "documents" in way else TEXT))
        done(lambda: getattr(protected, way)(**{"texts" if "documents" in way else "text": ["hi"]}))
        assert len(wire.sent) == 2 and wire.raw() == []
        assert all(b["user"] == b["safety_identifier"] == "[PII]" for b in wire.bodies("/embeddings"))
        assert protected.model_kwargs["user"] == model.model_kwargs["user"] == BOB


# --- LlamaIndex --------------------------------------------------------------


def _llamaindex(name: str):
    def load(module: str, cls: str):
        return getattr(pytest.importorskip(f"llama_index.llms.{module}"), cls)
    if name == "anthropic":
        return load("anthropic", "Anthropic")(model="claude-opus-4-8")
    if name == "google":
        return load("google_genai", "GoogleGenAI")(model="gemini-2.5-flash")
    return load("openai", "OpenAIResponses" if name == "openai responses" else "OpenAI")(model="gpt-4o")


@needs("llama_index.core")
class TestLlamaIndex:
    @pytest.fixture(params=["openai", "openai responses", "anthropic", "google"])
    def llm(self, request, wire, ward):  # noqa: F811
        from taintward.sdk.integrations.llamaindex import protect_llm
        return protect_llm(_llamaindex(request.param), ward=ward)

    @pytest.mark.parametrize("way", [
        "chat", "achat", "complete", "acomplete", "stream_chat", "astream_chat", "stream_complete",
        "astream_complete", "predict", "apredict", "stream", "astream"])
    def test_an_answer(self, llm, wire, way):  # noqa: F811
        from llama_index.core.llms import ChatMessage
        from llama_index.core.prompts import PromptTemplate
        call = getattr(llm, way)
        if way in ("predict", "apredict", "stream", "astream"):
            prompt = PromptTemplate("Look at this: {text}")
            out = done(lambda: call(prompt, text=TEXT))
        else:
            out = done(lambda: call([ChatMessage(role="user", content=TEXT)] if "chat" in way else TEXT))
        text = "".join(map(str, out)) if way in ("stream", "astream") else str(out[-1] if "stream" in way else out)
        assert wire.sent and wire.raw() == []
        assert SSN in text and BOB in text and "<SSN" not in text

    @pytest.mark.parametrize("way", [
        "structured_predict", "astructured_predict", "stream_structured_predict", "astream_structured_predict",
        "structured_predict_without_function_calling"])
    def test_a_structured_answer(self, llm, wire, way):  # noqa: F811
        from llama_index.core.prompts import ChatPromptTemplate, PromptTemplate
        if not hasattr(llm, way):
            pytest.skip("this LLM does not have it")
        for prompt in (PromptTemplate("Look at this: {text}"),
                       ChatPromptTemplate.from_messages([("system", f"You help {BOB}."), ("user", "{text}")])):
            wire.sent.clear()
            out = done(lambda: getattr(llm, way)(Answer, prompt, text=TEXT))
            assert wire.sent and wire.raw() == []
            streamed = "stream" in way  # LlamaIndex cannot read every such stream: None
            assert (out[-1] if streamed else out).ssn in ((SSN, None) if streamed else (SSN,))
            assert SSN in str(prompt.format(text=TEXT))  # the application's prompt

    @pytest.mark.parametrize("way", [
        "chat", "achat", "complete", "acomplete", "stream_chat", "astream_chat"])
    def test_a_structured_llm(self, llm, wire, way):  # noqa: F811
        from llama_index.core.llms import ChatMessage
        call = getattr(llm.as_structured_llm(Answer), way)
        out = done(lambda: call([ChatMessage(role="user", content=TEXT)] if "chat" in way else TEXT))
        assert wire.sent and wire.raw() == []
        out = out[-1] if isinstance(out, list) else out
        assert out.raw.ssn in ((SSN, None) if "stream" in way else (SSN,))  # None: see above
        assert str(out).endswith(out.raw.model_dump_json())

    @pytest.mark.parametrize("way", ["chat", "achat", "stream_chat", "astream_chat", "complete", "structured_predict"])
    @pytest.mark.parametrize("place", ["model", "additional", "call"])
    def test_text_in_the_settings(self, ward, wire, way, place):  # noqa: F811
        from llama_index.core.llms import ChatMessage
        from llama_index.core.prompts import PromptTemplate

        from taintward.sdk.integrations.llamaindex import protect_llm
        cls = pytest.importorskip("llama_index.llms.openai").OpenAIResponses
        texts = {"instructions": TEXT, "user": BOB, "metadata": {"who": BOB}}
        settings = {"model": {"instructions": TEXT, "user": BOB, "call_metadata": {"who": BOB}},
                    "additional": {"additional_kwargs": texts}, "call": {}}[place]
        given = texts if place == "call" else {}
        llm, question = protect_llm(cls(model="gpt-4o", **settings), ward=ward), f"Is it {SSN}?"
        if way == "structured_predict":
            llm.structured_predict(Answer, PromptTemplate(question), llm_kwargs=given)
        else:
            out = done(lambda: getattr(llm, way)([ChatMessage(role="user", content=question)] if "chat" in way
                                                 else question, **given))
            assert SSN in str(out[-1] if isinstance(out, list) else out)
        body = wire.bodies("/responses")[0]
        assert wire.raw() == [] and texts["user"] == BOB
        assert place != "model" or llm.instructions == TEXT
        if way == "structured_predict" and place != "call":  # LlamaIndex does not send them then
            assert "user" not in body and "instructions" not in body
        else:
            assert body["user"] == body["metadata"]["who"] == "<EMAIL_1>" and "<SSN_1>" in body["instructions"]

    def test_a_callback_that_asks_the_same_model(self, ward, wire):  # noqa: F811
        """Its request is one of its own, not a part of the one on its way."""
        from llama_index.core.instrumentation import get_dispatcher
        from llama_index.core.instrumentation.event_handlers import BaseEventHandler
        from llama_index.core.instrumentation.events.llm import LLMChatStartEvent
        from llama_index.core.llms import ChatMessage

        from taintward.sdk.integrations.llamaindex import protect_llm
        cls, got = pytest.importorskip("llama_index.llms.openai").OpenAI, []

        class Ask(BaseEventHandler):
            def handle(self, event, **kwargs):
                if isinstance(event, LLMChatStartEvent) and not got:
                    got.append("asked")
                    got.append(str(llm.chat([ChatMessage(role="user", content=TEXT)])))
        llm, handlers = protect_llm(cls(model="gpt-4o"), ward=ward), get_dispatcher().event_handlers
        handlers.append(Ask())
        try:
            llm.chat([ChatMessage(role="user", content="Hello")])
        finally:
            handlers.pop()
        assert SSN in got[1] and len(wire.sent) == 2 and wire.raw() == []

    @pytest.mark.parametrize("way", ["chat", "structured_predict"])
    def test_the_system_prompt_in_a_config_of_google(self, ward, wire, way):  # noqa: F811
        from google.genai.types import GenerateContentConfig
        from llama_index.core.prompts import PromptTemplate

        from taintward.sdk.integrations.llamaindex import protect_llm
        cls = pytest.importorskip("llama_index.llms.google_genai").GoogleGenAI
        config = GenerateContentConfig(system_instruction=TEXT)
        llm = protect_llm(cls(model="gemini-2.5-flash", generation_config=config), ward=ward)
        if way == "chat":
            assert SSN in str(llm.complete("What is my number?"))
        else:
            assert llm.structured_predict(Answer, PromptTemplate("What is my number?")).ssn == SSN
        assert wire.raw() == [] and any("<SSN_1>" in body for _, body in wire.sent)
        assert config.system_instruction == TEXT

    @pytest.mark.parametrize("way", ["chat_with_tools", "achat_with_tools", "stream_chat_with_tools",
                                     "astream_chat_with_tools", "predict_and_call", "apredict_and_call"])
    def test_tools(self, llm, wire, way):  # noqa: F811
        from llama_index.core.tools import FunctionTool

        def lookup(who: str) -> str:
            """Look up the number of a person."""
            return f"found {who}"
        tools, call = [FunctionTool.from_defaults(lookup)], getattr(llm, way)
        out = done(lambda: call(tools, user_msg=TEXT))
        assert wire.sent and wire.raw() == []
        if "predict" in way:
            assert str(out) == f"found {BOB}"
        else:
            calls = llm.get_tool_calls_from_response(out[-1] if isinstance(out, list) else out)
            assert [c.tool_kwargs for c in calls] == [{"who": BOB}]

    def test_all_methods_are_known(self):
        """One that is new here needs a look: can it send a text?"""
        from llama_index.core.llms.function_calling import FunctionCallingLLM
        answers = {"chat", "complete", "predict", "structured_predict", "chat_with_tools", "predict_and_call"}
        streams = {"stream", "stream_chat", "stream_complete", "stream_structured_predict", "stream_chat_with_tools"}
        assert methods(FunctionCallingLLM) == answers | streams | {f"a{n}" for n in answers | streams} | {
            "as_structured_llm",
            # send no text
            "check_callback_manager", "check_prompts", "class_name", "convert_chat_messages", "custom_model_dump",
            "dict", "from_dict", "from_json", "get_tool_calls_from_response", "json", "set_completion_to_prompt",
            "set_messages_to_prompt", "to_dict", "to_json", "to_payload"}

    @pytest.mark.parametrize("way", ["get_query_embedding", "aget_query_embedding", "get_text_embedding",
                                     "aget_text_embedding", "get_text_embedding_batch", "aget_text_embedding_batch"])
    def test_embeddings(self, ward, way):
        """``additional_kwargs``: what the classes for OpenAI and others add to a request."""
        from llama_index.core.embeddings import MockEmbedding
        sent = []

        class Recording(MockEmbedding):
            additional_kwargs: dict = {}

            def _get_text_embedding(self, text):
                sent.append((text, self.additional_kwargs))
                return [0.5] * 4

            async def _aget_text_embedding(self, text):
                return self._get_text_embedding(text)

            _get_query_embedding, _aget_query_embedding = _get_text_embedding, _aget_text_embedding
        model = Recording(embed_dim=4, additional_kwargs={"user": BOB, "extra_body": {"metadata": {"who": BOB}}})
        texts = [TEXT, "hi"] if "batch" in way else TEXT
        done(lambda: getattr(ward.protect_llamaindex_embedding(model), way)(texts))
        assert len(sent) == (2 if "batch" in way else 1) and SSN not in str(sent) and BOB not in str(sent)
        assert sent[0][1] == {"user": "[PII]", "extra_body": {"metadata": {"who": "[PII]"}}}
        assert model.additional_kwargs["user"] == BOB


# --- Pydantic AI -------------------------------------------------------------


def _pydantic_ai(name: str):
    if name.startswith("openai"):
        models = pydantic_ai_openai()
        return (models.OpenAIResponsesModel if name == "openai responses" else models.OpenAIChatModel)("gpt-4o")
    if name == "anthropic":
        from pydantic_ai.models.anthropic import AnthropicModel
        return AnthropicModel("claude-opus-4-8")
    from pydantic_ai.models.google import GoogleModel
    return GoogleModel("gemini-2.5-flash")


@needs("pydantic_ai")
class TestPydanticAI:
    @pytest.fixture(params=["openai", "openai responses", "anthropic", "google"])
    def model(self, request, wire, ward):  # noqa: F811
        from taintward.sdk.integrations.pydanticai import protect_model
        return protect_model(_pydantic_ai(request.param), ward=ward)

    @staticmethod
    def talk():
        from pydantic_ai.messages import ModelRequest, SystemPromptPart, UserPromptPart
        return [ModelRequest(parts=[SystemPromptPart(f"You help {BOB}."), UserPromptPart(TEXT)])]

    @pytest.mark.parametrize("way", ["text", "structured", "stream"])
    def test_an_agent(self, model, wire, ward, way):  # noqa: F811
        from pydantic_ai import Agent

        from taintward.sdk.integrations.pydanticai import wrap_tools

        def lookup(who: str) -> str:
            """Look up the number of a person."""
            return f"{who} has number {SSN}"
        agent = Agent(model, instructions=f"You help {BOB}.", toolsets=[wrap_tools([lookup], ward=ward)],
                      **({"output_type": Answer} if way == "structured" else {}))

        async def stream():
            async with agent.run_stream(f"Find the number of {BOB}") as run:
                return "".join([x async for x in run.stream_text(delta=True)])
        out = done(stream) if way == "stream" else agent.run_sync(f"Find the number of {BOB}").output
        assert len(wire.sent) >= 2 and wire.raw() == []
        assert SSN in str(out) and "<SSN" not in str(out)

    def test_token_counts(self, model, wire):  # noqa: F811
        from pydantic_ai.models import ModelRequestParameters
        messages = self.talk()
        before = copy.deepcopy(messages)

        async def count():
            return await model.count_tokens(messages, None, ModelRequestParameters())
        try:
            assert done(count).input_tokens == 9
        except NotImplementedError:
            pytest.skip("this model does not count")
        assert len(wire.sent) == 1 and wire.raw() == []
        assert "<SSN_1>" in wire.sent[0][1] and messages == before

    @pytest.mark.parametrize("place", ["model", "call"])
    @pytest.mark.parametrize("way", ["request", "request_stream", "count_tokens", "compact_messages", "batch_encode"])
    @pytest.mark.parametrize("name", ["openai", "openai responses", "anthropic"])
    def test_text_in_the_settings(self, ward, wire, name, way, place):  # noqa: F811
        from pydantic_ai.messages import ModelRequest, UserPromptPart
        from pydantic_ai.models import ModelRequestContext, ModelRequestParameters

        from taintward.sdk.integrations.pydanticai import protect_model
        own = {"anthropic_metadata": {"user_id": BOB}} if name == "anthropic" else {
            "openai_user": BOB, "extra_body": {"metadata": {"who": BOB}}}
        settings = {**own, "max_tokens": 50}
        model = _pydantic_ai(name)
        if place == "model":
            model._settings, given = settings, {"temperature": 0.5}
        else:
            given = settings
        model, params = protect_model(model, ward=ward), ModelRequestParameters()
        talk = [ModelRequest(parts=[UserPromptPart(f"Is it {SSN}?")])]

        async def ask():
            if way == "request_stream":
                async with model.request_stream(talk, given, params) as stream:
                    return [event async for event in stream]
            if way == "compact_messages":
                return await model.compact_messages(ModelRequestContext(
                    model=model, messages=talk, model_settings=given, model_request_parameters=params))
            if way == "batch_encode":
                from pydantic_ai.models.batch import BatchRequest
                return await model.batch_encode(BatchRequest(
                    custom_id="1", messages=talk, model_settings=given, model_request_parameters=params))
            return await getattr(model, way)(talk, given, params)
        try:
            out = done(ask)
        except (NotImplementedError, AttributeError) as e:
            pytest.skip(str(e))
        assert wire.raw() == [] and settings == {**own, "max_tokens": 50}
        body = str(out.body) if way == "batch_encode" else wire.sent[0][1]
        assert BOB not in body and SSN not in body
        if way.startswith("request"):
            assert "<EMAIL_1>" in body and ("50" in body) and (place == "call" or name == "anthropic" or "0.5" in body)

    def test_a_summary(self, model, wire):  # noqa: F811
        from pydantic_ai.messages import ModelRequest, UserPromptPart
        from pydantic_ai.models import ModelRequestContext, ModelRequestParameters
        messages, params = self.talk(), ModelRequestParameters()
        before = copy.deepcopy(messages)

        async def compact():
            context = ModelRequestContext(model=model, messages=messages, model_settings=None,
                                          model_request_parameters=params)
            return await model.compact_messages(context, instructions=f"Keep what {BOB} said.")
        try:
            summary = done(compact)
        except NotImplementedError:
            pytest.skip("this model writes no summaries")
        assert len(wire.sent) == 1 and wire.raw() == []
        assert messages == before
        assert "<SSN" not in str(summary)
        # The conversation goes on behind it, with the same meaning of a name.
        other = "999-88-7777"
        more = [summary, ModelRequest(parts=[UserPromptPart(f"And what about 321-54-9876 or {other}?")])]
        answer = done(lambda: model.request(more, None, params))
        assert wire.raw() == [] and "321-54-9876" not in wire.sent[1][1] and other not in wire.sent[1][1]
        names = re.search(r"And what about (<\w+>) or (<\w+>)\?", wire.sent[1][1]).groups()
        assert "<SSN_1>" not in names and "<EMAIL_1>" not in names
        said = re.search(r"<SSN_\d+>", wire.sent[1][1]).group()  # the model repeats the first one
        assert f"It is { {'<SSN_1>': SSN, names[0]: '321-54-9876'}[said] }, for {BOB}." in str(answer)
        # Both models know that a placeholder is kept as it is.
        assert all("Copy each placeholder exactly" in body for _, body in wire.sent)

    def test_a_batch(self, model, wire, caplog):  # noqa: F811
        """An answer of a batch comes in another call, maybe in another
        process. So its requests get masks, as with our own clients."""
        batch = pytest.importorskip("pydantic_ai.models.batch")
        from pydantic_ai.models import ModelRequestParameters
        request = batch.BatchRequest(custom_id="1", messages=self.talk(), model_settings=None,
                                     model_request_parameters=ModelRequestParameters())
        try:
            encoded = done(lambda: model.batch_encode(request))
        except NotImplementedError:
            pytest.skip("this model has no batches")
        body = str(encoded.body)
        assert SSN not in body and BOB not in body and "[PII]" in body and "<SSN" not in body
        assert wire.raw() == []

    def test_all_methods_are_known(self):
        """One that is new here needs a look: can it send a text?"""
        from pydantic_ai.models import Model
        assert methods(Model) == {
            "batch_encode", "compact_messages", "count_tokens", "request", "request_stream",
            # only prepare what these send
            "customize_request_parameters", "prepare_messages", "prepare_request",
            # send no text: a batch has been encoded by then
            "accepts_stateless_artifacts", "batch_cancel", "batch_create", "batch_decode", "batch_request_size",
            "batch_results", "batch_status", "cancel_suspended_response", "continuation_delay",
            "resolve_cache_retention", "resolve_prompt_cache_retention", "supported_native_tools",
            "unsupported_native_tool_settings"}


# --- Google ADK --------------------------------------------------------------


@needs("google.adk")
class TestGoogleADK:
    @pytest.mark.parametrize("stream", [False, True])
    @pytest.mark.parametrize("kept", [False, True], ids=["", "kept by Google"])
    def test_an_agent(self, wire, ward, stream, kept):  # noqa: F811
        """``kept``: a request sends only what is new, and an answer in a
        stream has one part for each piece."""
        from google.adk.agents import LlmAgent, RunConfig
        from google.adk.agents.run_config import StreamingMode
        from google.adk.models import Gemini
        from google.adk.runners import InMemoryRunner
        from google.genai import types

        from taintward.sdk.integrations.google_adk import protect_model, wrap_tools

        def lookup(who: str) -> dict:
            """Look up the number of a person."""
            return {"who": who, "number": SSN}
        llm = Gemini(model="gemini-2.5-flash", use_interactions_api=kept)
        agent = LlmAgent(name="clerk", instruction="You help.", model=protect_model(llm, ward=ward),
                         tools=wrap_tools([lookup], ward=ward))
        config = RunConfig(streaming_mode=StreamingMode.SSE if stream else StreamingMode.NONE)

        async def run(*questions):
            runner = InMemoryRunner(agent=agent, app_name="app")
            session = await runner.session_service.create_session(app_name="app", user_id="u")
            for question in questions:
                text = types.Content(role="user", parts=[types.Part(text=question)])
                yield [e async for e in runner.run_async(user_id="u", session_id=session.id, new_message=text,
                                                         run_config=config)]

        async def read():
            return [events async for events in run(f"Find the number of {BOB}", "And the one of alice@example.com?")]
        for events in asyncio.run(read()):  # the fake model names the first person
            assert "".join(p.text for p in events[-1].content.parts) == f"It is {SSN}, for {BOB}."
            pieces = [p.text for e in events[:-1] if e.partial for p in e.content.parts if p.text]
            assert "".join(pieces) == (f"It is {SSN}, for {BOB}." if stream else "")
        assert len(wire.sent) == 3 and wire.raw() == [] and "alice@" not in str(wire.sent)
        assert ("previous_interaction_id" in wire.sent[-1][1]) is kept

    @pytest.mark.parametrize("stream", [False, True])
    def test_text_in_the_settings(self, wire, ward, monkeypatch, stream):  # noqa: F811
        """What a LiteLlm gets goes into each request."""
        litellm = pytest.importorskip("litellm")
        from google.adk.models import LlmRequest
        from google.adk.models.lite_llm import LiteLlm
        from google.genai import types

        from taintward.sdk.integrations.google_adk import protect_model
        monkeypatch.setattr(litellm, "disable_aiohttp_transport", True)
        own = {"user": BOB, "extra_body": {"safety_identifier": BOB, "metadata": {"name": BOB}}}
        llm = LiteLlm(model="openai/gpt-4o", **own)
        request = LlmRequest(model="openai/gpt-4o", contents=[
            types.Content(role="user", parts=[types.Part(text=TEXT)])])

        async def run():
            return [r async for r in protect_model(llm, ward=ward).generate_content_async(request, stream)]
        out = asyncio.run(run())
        (body,) = wire.bodies("/chat/completions")
        assert wire.raw() == [] and body["user"] == body["safety_identifier"] == body["metadata"]["name"]
        assert SSN in str(out[-1].content) and BOB in str(out[-1].content)
        assert {k: llm._additional_args[k] for k in own} == own

    def test_labels(self, wire, ward):  # noqa: F811
        """Vertex AI gets them with the request."""
        from google.adk.models import BaseLlm, LlmRequest, LlmResponse
        from google.genai import types

        from taintward.sdk.integrations.google_adk import protect_model
        sent = []

        class Scripted(BaseLlm):
            async def generate_content_async(self, llm_request, stream=False):
                sent.append(llm_request.config)
                yield LlmResponse(content=types.Content(role="model", parts=[types.Part(text="ok")]))
        config = types.GenerateContentConfig(labels={"name": BOB, "plan": "pro"}, http_options=types.HttpOptions(
            extra_body={"labels": {"name": BOB}}))
        request = LlmRequest(model="gemini-2.5-flash", config=config)

        async def run():
            return [r async for r in protect_model(Scripted(model="gemini-2.5-flash"), ward=ward
                                                   ).generate_content_async(request)]
        asyncio.run(run())
        assert sent[0].labels == {"name": "<EMAIL_1>", "plan": "pro"}
        assert sent[0].http_options.extra_body == {"labels": {"name": "<EMAIL_1>"}}
        assert config.labels["name"] == config.http_options.extra_body["labels"]["name"] == BOB

    def test_all_methods_are_known(self):
        """One that is new here needs a look: can it send a text?"""
        from google.adk.models import BaseLlm, Gemini
        known = {"generate_content_async", "connect", "supported_models"}
        assert methods(BaseLlm) == known and methods(Gemini) == known


# --- LiteLLM -----------------------------------------------------------------


@needs("litellm")
class TestLiteLLM:
    @pytest.fixture
    def lite(self, wire, ward, monkeypatch):  # noqa: F811
        import litellm

        from taintward.sdk.integrations.litellm import protect_litellm
        monkeypatch.setattr(litellm, "disable_aiohttp_transport", True)
        return protect_litellm(ward=ward)

    @pytest.mark.parametrize("way", [
        "completion", "acompletion", "completion_with_retries", "acompletion_with_retries", "batch_completion",
        "client", "router", "async router", "responses", "aresponses", "anthropic_messages",
        "anthropic.messages", "text_completion", "atext_completion"])
    def test_an_answer(self, lite, wire, way):  # noqa: F811
        talk = [{"role": "user", "content": TEXT}]
        chat = {"model": "gpt-4o", "messages": talk}
        claude = {"model": "anthropic/claude-opus-4-8", "messages": talk, "max_tokens": 50}

        def router():
            return lite.Router(model_list=[{"model_name": "gpt-4o", "litellm_params": {
                "model": "gpt-4o", "api_key": "test"}}])
        out = done({
            "completion": lambda: lite.completion(**chat),
            "acompletion": lambda: lite.acompletion(**chat),
            "completion_with_retries": lambda: lite.completion_with_retries(**chat),
            "acompletion_with_retries": lambda: lite.acompletion_with_retries(**chat),
            "batch_completion": lambda: lite.batch_completion(model="gpt-4o", messages=[talk, talk]),
            "client": lambda: lite.LiteLLM(api_key="test").chat.completions.create(**chat),
            "router": lambda: router().completion(**chat),
            "async router": lambda: router().acompletion(**chat),
            "responses": lambda: lite.responses(model="gpt-4o", input=TEXT),
            "aresponses": lambda: lite.aresponses(model="gpt-4o", input=TEXT),
            "anthropic_messages": lambda: lite.anthropic_messages(**claude),
            "anthropic.messages": lambda: lite.anthropic.messages.acreate(**claude),
            "text_completion": lambda: lite.text_completion(model="gpt-3.5-turbo-instruct", prompt=TEXT),
            "atext_completion": lambda: lite.atext_completion(model="gpt-3.5-turbo-instruct", prompt=TEXT),
        }[way])
        assert wire.sent and wire.raw() == []
        assert SSN in str(out) and "<SSN" not in str(out)

    @pytest.mark.parametrize("way", ["anthropic_messages", "completion", "acompletion"])
    def test_a_stream(self, lite, wire, way):  # noqa: F811
        model = "anthropic/claude-opus-4-8"
        try:
            out = done(lambda: getattr(lite, way)(
                model=model, messages=[{"role": "user", "content": TEXT}], max_tokens=50, stream=True))
        except ImportError as e:
            if way != "anthropic_messages":
                raise
            pytest.skip(f"LiteLLM needs the packages of its proxy for it: {e}")
        text = b"".join(out).decode() if out and isinstance(out[0], bytes) else str(out)
        assert wire.sent and wire.raw() == []
        assert "<SSN" not in text and "<EM" not in text
        said = [json.loads(line[6:]) for line in text.splitlines() if line.startswith("data: {")] if isinstance(
            out[0], bytes) else [c.model_dump() for c in out]
        assert SSN in "".join(str((e.get("delta") or {}).get("text") or "") if "delta" in e else str(
            ((e.get("choices") or [{}])[0].get("delta") or {}).get("content") or "") for e in said)

    # Arguments without a name, too. Some async functions have no names for them.
    OTHER = {
        "completion": lambda lite, talk: lite.completion("gpt-4o", talk),
        "acompletion": lambda lite, talk: lite.acompletion("gpt-4o", talk),
        "responses": lambda lite, talk: lite.responses(TEXT, "gpt-4o"),
        "aresponses": lambda lite, talk: lite.aresponses(TEXT, "gpt-4o"),
        "anthropic_messages": lambda lite, talk: lite.anthropic_messages(50, talk, "anthropic/claude-opus-4-8"),
        "anthropic.messages.create": lambda lite, talk: lite.anthropic.messages.create(50, talk, "openai/gpt-4o"),
        "text_completion": lambda lite, talk: lite.text_completion(TEXT, "gpt-3.5-turbo-instruct"),
        "atext_completion": lambda lite, talk: lite.atext_completion(TEXT, "gpt-3.5-turbo-instruct"),
        "compact_responses": lambda lite, talk: lite.compact_responses(TEXT, "gpt-4o", BOB),
        "acompact_responses": lambda lite, talk: lite.acompact_responses(TEXT, "gpt-4o", BOB),
        "moderation": lambda lite, talk: lite.moderation(TEXT, "omni-moderation-latest"),
        "amoderation": lambda lite, talk: lite.amoderation(TEXT, "omni-moderation-latest"),
        "rerank": lambda lite, talk: lite.rerank("cohere/rerank-v3.5", TEXT, [TEXT], api_key="test"),
        "arerank": lambda lite, talk: lite.arerank("cohere/rerank-v3.5", TEXT, [{"text": TEXT}], api_key="test"),
        "speech": lambda lite, talk: lite.speech("openai/tts-1", TEXT, "alloy", instructions=BOB),
        "aspeech": lambda lite, talk: lite.aspeech("openai/tts-1", TEXT, "alloy", instructions=BOB),
        "image_generation": lambda lite, talk: lite.image_generation(TEXT, "openai/dall-e-3"),
        "aimage_generation": lambda lite, talk: lite.aimage_generation(TEXT, "openai/dall-e-3"),
        "image_edit": lambda lite, talk: lite.image_edit(b"png", TEXT, "openai/gpt-image-1"),
        "aimage_edit": lambda lite, talk: lite.aimage_edit(b"png", "openai/gpt-image-1", TEXT),
        "embedding": lambda lite, talk: lite.embedding("text-embedding-3-small", [TEXT]),
        "aembedding": lambda lite, talk: lite.aembedding("text-embedding-3-small", [TEXT]),
        "acount_tokens": lambda lite, talk: lite.acount_tokens("anthropic/claude-opus-4-8", talk, None, BOB),
    }

    @pytest.mark.parametrize("way", OTHER)
    def test_other_requests(self, lite, wire, way):  # noqa: F811
        out = done(lambda: self.OTHER[way](lite, [{"role": "user", "content": TEXT}]))
        assert wire.sent and wire.raw() == [] and "<" not in str(out).replace("<litellm", "").replace("<coroutine", "")

    def test_the_documents_of_a_ranking(self, lite, wire):  # noqa: F811
        documents = [f"mail of {BOB}", {"text": f"number {SSN}"}]
        out = lite.rerank(model="cohere/rerank-v3.5", query=TEXT, documents=documents, api_key="test",
                          return_documents=True)
        assert wire.raw() == [] and "<EMAIL_1>" in wire.sent[0][1] and "<SSN_1>" in wire.sent[0][1]
        assert out.results[0]["document"] == {"text": f"mail of {BOB}"}
        assert documents == [f"mail of {BOB}", {"text": f"number {SSN}"}]

    @pytest.mark.parametrize("way", ["responses", "aresponses", "compact_responses", "anthropic_messages",
                                     "completion", "acompletion"])
    def test_fields_next_to_the_messages(self, lite, wire, way, monkeypatch):  # noqa: F811
        monkeypatch.setattr(lite, "enable_preview_features", True)  # completion() sends its metadata, too
        own = {"metadata": {"user_id": BOB}, "user": BOB, "safety_identifier": BOB, "prompt_cache_key": BOB}
        given = {"model": "gpt-4o", "input": "hi", "instructions": BOB} if "responses" in way else {
            "model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}
        if way == "anthropic_messages":
            own = {"metadata": {"user_id": BOB}, "system": f"You help {BOB}."}
            given.update(model="anthropic/claude-opus-4-8", max_tokens=50)
        before = copy.deepcopy(own)
        done(lambda: getattr(lite, way)(**given, **own))
        assert wire.raw() == [] and own == before
        assert "<EMAIL_1>" in wire.sent[0][1] and ("user_id" in wire.sent[0][1] or way == "compact_responses")

    @pytest.mark.parametrize("way", ["embedding", "aembedding", "text_completion", "image_generation", "speech"])
    def test_the_id_of_the_user(self, lite, wire, way):  # noqa: F811
        given = {"embedding": {"input": [1, 2]}, "speech": {"input": "hi", "voice": "alloy"}}.get(
            way.removeprefix("a"), {"prompt": "hi"})
        done(lambda: getattr(lite, way)(model="openai/gpt-4o", user=BOB, extra_body={"safety_identifier": BOB}, **given))
        assert wire.sent and wire.raw() == []

    @pytest.mark.parametrize("way", ["create_file", "acreate_file"])
    def test_a_batch_file(self, lite, wire, way):  # noqa: F811
        line = {"custom_id": "1", "method": "POST", "url": "/v1/chat/completions",
                "body": {"model": "gpt-4o", "messages": [{"role": "user", "content": TEXT}]}}
        done(lambda: getattr(lite, way)(("batch.jsonl", json.dumps(line).encode()), "batch",
                                        custom_llm_provider="openai"))
        assert wire.raw() == [] and "[PII]" in wire.sent[0][1]

    @pytest.mark.parametrize("way", ["completion", "acompletion"])
    def test_a_callback_that_asks_a_model(self, lite, wire, way):  # noqa: F811
        """It runs inside the call, but its request is one of its own."""
        from litellm.integrations.custom_logger import CustomLogger
        asked = []

        class Judge(CustomLogger):
            def log_pre_api_call(self, model, messages, kwargs):
                if not asked:
                    asked.append(1)
                    asked.append(lite.completion(model="gpt-4o", messages=[
                        {"role": "user", "content": f"Is 321-54-9876 the number of {messages[-1]['content']}"}]))
        lite.callbacks.append(Judge())
        try:
            out = done(lambda: getattr(lite, way)(model="gpt-4o", messages=[{"role": "user", "content": TEXT}]))
        finally:
            lite.callbacks.clear()
            for hooks in (lite.input_callback, lite.success_callback, lite.failure_callback,
                          lite._async_success_callback, lite._async_failure_callback):
                hooks.clear()
        assert len(asked) == 2 and len(wire.sent) == 2
        assert wire.raw() == [] and "321-54-9876" not in wire.sent[0][1]
        assert SSN in str(out) and "<SSN" not in str(out)

