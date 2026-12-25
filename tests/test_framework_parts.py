"""Every kind of message part that Pydantic AI, LlamaIndex and Google ADK have.

These frameworks pass typed objects to the model, not dicts, and add new kinds
of parts often. Each test here builds every kind that the installed version
has, with a raw value in every field, and checks what the wrapped model gets.
A field that keeps the value must be on the list of the test (ids, names,
addresses, what the provider signed), so a new kind of part or a new field
that goes out unread fails the test."""

from __future__ import annotations

import asyncio
import base64
import dataclasses
import enum
import importlib.util
import os
import types as pytypes
import typing

import pytest

from taintward.sdk.integrations import Ward
from taintward.sdk.integrations._payload import redact_structure
from taintward.sdk.placeholders import PlaceholderMap

os.environ.setdefault("PYDANTIC_AI_NO_BANNER", "1")

SSN = "234-12-1234"
TEXT = f"SSN {SSN}"


def _has(mod: str) -> bool:
    try:
        return importlib.util.find_spec(mod) is not None
    except ModuleNotFoundError:
        return False


def _kinds(t) -> list:
    """The classes of a (nested, annotated) union."""
    t = getattr(t, "__value__", t)
    origin = typing.get_origin(t)
    if origin is typing.Annotated:
        return _kinds(typing.get_args(t)[0])
    if origin in (typing.Union, pytypes.UnionType):
        return list(dict.fromkeys(c for a in typing.get_args(t) for c in _kinds(a)))
    return [origin if isinstance(origin, type) and dataclasses.is_dataclass(origin) else t]


def _raw_value(t, build):
    """A value of type ``t`` with the SSN in it, or None if it has no text."""
    for kind in _kinds(t):
        if isinstance(kind, typing.TypeVar) or type(kind).__name__ == "TypeVar":
            return "model_retry"
        origin = typing.get_origin(kind)
        args = typing.get_args(kind)
        if kind is str:
            return TEXT
        if kind is typing.Any or kind is dict or origin is dict or hasattr(kind, "__total__"):
            return {"note": SSN}
        if origin is typing.Literal:
            return args[0]
        if origin in (list, typing.Sequence) or str(origin) == "<class 'collections.abc.Sequence'>":
            item = _raw_value(args[0], build) if args else TEXT
            return None if item is None else [item]
        if isinstance(kind, type) and not issubclass(kind, enum.Enum):
            made = build(kind)
            if made is not None:
                return made
    return None


def _raw_fields(obj, kept: set[str], path: str = "") -> list[str]:
    """The fields of ``obj`` that still hold the raw value, but for ``kept``."""
    if dataclasses.is_dataclass(obj):
        fields = {f.name: getattr(obj, f.name) for f in dataclasses.fields(obj)}
    elif hasattr(type(obj), "model_fields"):
        fields = {k: getattr(obj, k) for k in type(obj).model_fields}
    elif isinstance(obj, (list, tuple)):
        return [x for v in obj for x in _raw_fields(v, kept, path)]
    else:
        return [path] if SSN in repr(obj) else []
    return [x for k, v in fields.items() if k not in kept
            for x in _raw_fields(v, kept, f"{path}.{k}" if path else k)]


# ---------------------------------------------------------------------------
# Pydantic AI
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not _has("pydantic_ai"), reason="pydantic-ai not installed")
class TestPydanticAI:
    # Ids and names, addresses of files, data the provider made and wants back
    # as it is, data for the application that no model gets.
    KEPT = {
        "id", "tool_call_id", "tool_name", "tool_kind", "tools_added", "name",
        "provider_name", "provider_details", "signature", "vendor_metadata", "file_id",
        "url", "media_type", "_media_type", "_identifier", "metadata", "dynamic_ref", "retry",
        "base_hash", "settings",
    }

    @staticmethod
    def _build(cls):
        if not dataclasses.is_dataclass(cls):
            return None
        if cls.__name__ == "BinaryContent":
            return cls(data=b"abc", media_type="image/png")
        hints = typing.get_type_hints(cls, include_extras=True)
        kwargs = {}
        for f in dataclasses.fields(cls):
            if f.init and f.name not in ("timestamp", "anchor"):
                value = _raw_value(hints[f.name], TestPydanticAI._build)
                if value is not None:
                    kwargs[f.name] = value
        return cls(**kwargs)

    @staticmethod
    def _sent(message, params=None):
        """What the wrapped model gets for ``message``."""
        from pydantic_ai.messages import (
            ModelRequest,
            ModelResponse,
            TextPart,
            UserPromptPart,
        )
        from pydantic_ai.models import Model, ModelRequestParameters

        seen: list = []

        class Recorder(Model):
            model_name = "m"
            system = "test"

            async def request(self, messages, model_settings, model_request_parameters):
                seen.append((messages, model_request_parameters))
                return ModelResponse(parts=[TextPart("ok")])

        model = Ward().protect_pydantic_ai_model(Recorder())
        asyncio.run(model.request([message, ModelRequest(parts=[UserPromptPart("go on")])],
                                  None, params or ModelRequestParameters()))
        return seen[0]

    def _message(self, part, side):
        from pydantic_ai.messages import ModelRequest, ModelResponse
        return (ModelRequest if side == "ModelRequestPart" else ModelResponse)(parts=[part])

    @pytest.mark.parametrize("side", ["ModelRequestPart", "ModelResponsePart"])
    def test_every_part_kind(self, side):
        import pydantic_ai.messages as pm
        kinds = _kinds(getattr(pm, side))
        assert len(kinds) >= 6
        leaks = {}
        for kind in kinds:
            part = self._build(kind)
            if getattr(part, "speaker", None):
                part.speaker = "user" if side == "ModelRequestPart" else "assistant"
            if kind is getattr(pm, "CompactionPart", None) and side == "ModelRequestPart":
                part = kind(content=TEXT)  # a summary that the application wrote
            messages, _ = self._sent(self._message(part, side))
            leaks[kind.__name__] = _raw_fields(messages[0].parts, self.KEPT)
        assert {k: v for k, v in leaks.items() if v} == {}

    def test_every_kind_of_user_content(self):
        import pydantic_ai.messages as pm
        leaks = {}
        for kind in _kinds(pm.UserContent):
            item = TEXT if kind is str else self._build(kind)
            if item is not None:
                part = pm.UserPromptPart(["look at this", item])
                messages, _ = self._sent(pm.ModelRequest(parts=[part]))
                sent = messages[0].parts[0].content
                assert len(sent) == 2 and sent[0] == "look at this"
                leaks[getattr(kind, "__name__", str(kind))] = _raw_fields(sent[1:], self.KEPT)
        assert len(leaks) >= 6
        assert {k: v for k, v in leaks.items() if v} == {}

    @pytest.mark.parametrize("media_type", ["text/plain", "text/csv", "application/json"])
    def test_a_text_file_is_read_like_text(self, media_type):
        """Providers that take no such file get its text in the prompt."""
        import pydantic_ai.messages as pm
        png = pm.BinaryContent(data=b"\x89PNG " + SSN.encode(), media_type="image/png")
        text = pm.BinaryContent(data=f'{{"ssn": "{SSN}"}}'.encode(), media_type=media_type)
        old = pm.BinaryContent(data=f"Müller, SSN {SSN}".encode("latin-1"), media_type=media_type)
        wide = pm.BinaryContent(data=TEXT.encode("utf-16"), media_type=media_type)
        messages, _ = self._sent(pm.ModelRequest(
            parts=[pm.UserPromptPart([png, text, old, wide])]))
        sent = messages[0].parts[0].content
        assert sent[0] == png  # an image is not text
        assert sent[1].data == b'{"ssn": "<SSN_1>"}' and sent[1].media_type == media_type
        assert sent[2].data == "Müller, SSN <SSN_1>".encode("latin-1")
        assert sent[3].data.decode("utf-16") == "SSN <SSN_1>"

    @pytest.mark.parametrize("kind", ["static", "function", "run"])
    def test_instructions_of_an_agent(self, kind):
        """The model reads them from the request parameters, not from the
        message. They went out as they are, and so without the line that
        explains the placeholders."""
        from pydantic_ai import Agent
        from pydantic_ai.messages import ModelResponse, TextPart
        from pydantic_ai.models.function import FunctionModel

        seen = []

        def reply(messages, info):
            seen.append((info.instructions, repr(messages)))
            return ModelResponse(parts=[TextPart("It is <SSN_1>.")])

        model = Ward().protect_pydantic_ai_model(FunctionModel(reply))
        agent = Agent(model, instructions=TEXT if kind == "static" else None)
        if kind == "function":
            agent.instructions(lambda: TEXT)
        r = agent.run_sync("What is it?", instructions=TEXT if kind == "run" else None)
        instructions, messages = seen[0]
        assert "SSN <SSN_1>" in instructions and "placeholders: <SSN_1>" in instructions
        assert SSN not in instructions and SSN not in messages
        assert r.output == f"It is {SSN}."

    @pytest.mark.parametrize("api", ["chat", "responses"])
    def test_instructions_over_http(self, api):
        httpx = pytest.importorskip("httpx")
        openai = pytest.importorskip("openai")
        from pydantic_ai import Agent
        from pydantic_ai.models.openai import OpenAIChatModel, OpenAIResponsesModel
        from pydantic_ai.providers.openai import OpenAIProvider

        sent = []

        def answer(request):
            sent.append(request.content.decode())
            return httpx.Response(500, json={"error": {"message": "stop here"}})

        client = openai.AsyncOpenAI(
            api_key="t", base_url="http://fake.local/v1", max_retries=0,
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(answer)))
        make = OpenAIChatModel if api == "chat" else OpenAIResponsesModel
        model = make("m", provider=OpenAIProvider(openai_client=client))
        agent = Agent(Ward().protect_pydantic_ai_model(model), instructions=TEXT)
        with pytest.raises(Exception, match="stop here"):
            agent.run_sync(f"Mine is {SSN}, too")
        assert len(sent) == 1 and SSN not in sent[0]
        assert "Mine is <SSN_1>, too" in sent[0] and "SSN <SSN_1>" in sent[0]

    def test_rejected_output_goes_back_with_placeholders(self):
        """The model's answer was restored for the validator. When it is
        refused, the framework sends it back in the error."""
        from pydantic import BaseModel, field_validator
        from pydantic_ai import Agent, PromptedOutput
        from pydantic_ai.messages import ModelResponse, TextPart
        from pydantic_ai.models.function import FunctionModel

        got, sent = [], []

        class Out(BaseModel):
            ssn: str

            @field_validator("ssn")
            @classmethod
            def first_is_refused(cls, v):
                got.append(v)
                if len(got) == 1:
                    raise ValueError(f"not {v}")
                return v

        def reply(messages, info):
            sent.append(repr(messages) + str(info.instructions))
            return ModelResponse(parts=[TextPart('{"ssn": "<SSN_1>"}')])

        model = Ward().protect_pydantic_ai_model(FunctionModel(reply))
        r = Agent(model, output_type=PromptedOutput(Out), retries=1).run_sync(TEXT)
        assert r.output.ssn == SSN and got == [SSN, SSN]
        assert len(sent) == 2 and not any(SSN in s for s in sent)

    def test_tool_calls_that_the_provider_ran(self):
        """Their results hold fields that the provider encrypted."""
        import pydantic_ai.messages as pm
        page = {"type": "web_search_result", "title": TEXT, "url": "https://example.com/a",
                "encrypted_content": f"abc/{SSN}/xyz", "page_age": None}
        part = pm.NativeToolReturnPart(tool_name="web_search", content=[page], tool_call_id="c",
                                       provider_name="anthropic")
        messages, _ = self._sent(pm.ModelResponse(parts=[part]))
        assert messages[0].parts[0].content == [{**page, "title": "SSN <SSN_1>"}]


# ---------------------------------------------------------------------------
# LlamaIndex
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not _has("llama_index.core"), reason="llama-index not installed")
class TestLlamaIndex:
    KEPT = {
        "tool_call_id", "tool_name", "url", "path", "document_mimetype", "image_mimetype",
        "video_mimetype", "format", "detail", "additional_information", "cache_control",
    }

    @staticmethod
    def _build(cls):
        if not hasattr(cls, "model_fields"):
            return None
        kwargs = {}
        for name, f in cls.model_fields.items():
            if name in ("path", "url", "data", "image", "audio", "video", "block_type"):
                continue
            value = _raw_value(f.annotation, TestLlamaIndex._build)
            if value is not None:
                kwargs[name] = value
        if "additional_location_info" in kwargs:
            kwargs["additional_location_info"] = {"page": 1}
        return cls(**kwargs)

    @staticmethod
    def _sent(*messages):
        from llama_index.core.llms import MockLLM
        seen: list = []

        class Recorder(MockLLM):
            def chat(self, messages, **kwargs):
                seen.append(messages)
                return super().chat(messages, **kwargs)

        Ward().protect_llamaindex_llm(Recorder()).chat(list(messages))
        return [m for m in seen[0] if m.role != "system"]

    def test_every_block_kind(self):
        from llama_index.core.llms import ChatMessage
        kinds = _kinds(ChatMessage.model_fields["blocks"].annotation.__args__[0])
        assert len(kinds) >= 8
        leaks = {}
        for kind in kinds:
            (m,) = self._sent(ChatMessage(role="user", blocks=[self._build(kind)]))
            leaks[kind.__name__] = _raw_fields(m.blocks, self.KEPT)
        assert {k: v for k, v in leaks.items() if v} == {}

    def test_a_text_file_is_read_like_text(self):
        from llama_index.core.base.llms.types import DocumentBlock
        from llama_index.core.llms import ChatMessage
        (m,) = self._sent(ChatMessage(role="user", blocks=[
            DocumentBlock(data=TEXT.encode(), document_mimetype="text/plain"),
            DocumentBlock(data=b"%PDF " + SSN.encode(), document_mimetype="application/pdf")]))
        assert m.blocks[0].resolve_document().read() == b"SSN <SSN_1>"
        assert m.blocks[1].resolve_document().read() == b"%PDF " + SSN.encode()

    def test_signatures_of_gemini_are_bytes(self):
        """The Gemini integration keeps them in ``additional_kwargs``. A call
        with one in the history ended in a UnicodeDecodeError."""
        from llama_index.core.base.llms.types import (
            TextBlock,
            ThinkingBlock,
            ToolCallBlock,
        )
        from llama_index.core.llms import ChatMessage
        signature = bytes(range(200, 256)) + f"/{SSN}/".encode()
        answer = ChatMessage(role="assistant", blocks=[
            ThinkingBlock(content=TEXT, additional_information={"thought_signature": signature}),
            TextBlock(text=TEXT),
            ToolCallBlock(tool_call_id="c", tool_name="f", tool_kwargs={"ssn": SSN})],
            additional_kwargs={"thought_signatures": [signature, None], "note": TEXT})
        user, back = self._sent(ChatMessage(role="user", content=TEXT), answer)
        assert back.additional_kwargs == {"thought_signatures": [signature, None],
                                          "note": "SSN <SSN_1>"}
        thinking, text, call = back.blocks
        assert thinking.additional_information == {"thought_signature": signature}
        assert thinking.content == text.text == "SSN <SSN_1>"
        assert call.tool_kwargs == {"ssn": "<SSN_1>"}


# ---------------------------------------------------------------------------
# Google ADK
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not _has("google.adk"), reason="google-adk not installed")
class TestGoogleADK:
    KEPT = {"id", "name", "mime_type", "file_uri", "language_code", "thought_signature", "data",
            "start_offset", "end_offset", "json_path"}

    @staticmethod
    def _build(cls):
        if not hasattr(cls, "model_fields"):
            return None
        kwargs = {}
        for name, f in cls.model_fields.items():
            value = b"abc" if bytes in _kinds(f.annotation) \
                else _raw_value(f.annotation, TestGoogleADK._build)
            if value is not None:
                kwargs[name] = value
        return cls(**kwargs) if kwargs else None

    @staticmethod
    def _sent(part, answer=None):
        """What the wrapped model gets for ``part``, and the last answer."""
        from google.adk.models import BaseLlm, LlmRequest, LlmResponse
        from google.genai import types
        seen: list = []

        class Recorder(BaseLlm):
            async def generate_content_async(self, llm_request, stream=False):
                seen.append(llm_request)
                yield LlmResponse(content=types.Content(
                    role="model", parts=[answer or types.Part(text="ok")]))

        llm = Ward().protect_adk_model(Recorder(model="m"))

        async def ask():
            request = LlmRequest(model="m", contents=[types.Content(role="user", parts=[part])])
            return [r async for r in llm.generate_content_async(request)]

        out = asyncio.run(ask())
        return seen[0].contents[0].parts[0], out[-1].content.parts[0]

    def test_every_part_field(self):
        from google.genai import types
        leaks, checked = {}, 0
        for name, f in types.Part.model_fields.items():
            value = _raw_value(f.annotation, self._build)
            if value is None or name in self.KEPT or SSN not in repr(value):
                continue
            checked += 1
            sent, _ = self._sent(types.Part(**{name: value}))
            leaks[name] = _raw_fields(sent, self.KEPT)
        assert checked >= 7
        assert {k: v for k, v in leaks.items() if v} == {}

    def test_code_that_the_model_ran_goes_back_with_placeholders(self):
        """The answer is restored for the application, and ADK keeps it in the
        session: the next request sent the real value to the provider."""
        from google.genai import types
        code = types.Part(executable_code=types.ExecutableCode(
            code="print('<SSN_1>')", language="PYTHON"), thought_signature=b"\xff/sig")
        _, restored = self._sent(types.Part(text=TEXT), answer=code)
        assert restored.executable_code.code == f"print('{SSN}')"
        sent, _ = self._sent(restored)
        assert sent.executable_code.code == "print('<SSN_1>')"
        assert sent.executable_code.language == code.executable_code.language
        assert sent.thought_signature == b"\xff/sig"

    def test_a_text_file_is_read_like_text(self):
        from google.genai import types
        sent, _ = self._sent(types.Part.from_bytes(data=TEXT.encode(), mime_type="text/csv"))
        assert sent.inline_data.data == b"SSN <SSN_1>"
        pdf = types.Part.from_bytes(data=b"%PDF " + SSN.encode(), mime_type="application/pdf")
        sent, _ = self._sent(pdf)
        assert sent == pdf


# ---------------------------------------------------------------------------
# Files in the messages of the plain clients and of LangChain
# ---------------------------------------------------------------------------

def _b64(data) -> str:
    return base64.b64encode(data if isinstance(data, bytes) else data.encode()).decode()


# The ways to put a file into a message: OpenAI, and LangChain old and new.
FILES = {
    "openai": lambda mime, data: {"type": "file", "file": {
        "filename": "a", "file_data": f"data:{mime};base64,{data}"}},
    "langchain v0": lambda mime, data: {
        "type": "file", "source_type": "base64", "mime_type": mime, "data": data},
    "langchain v1": lambda mime, data: {"type": "file", "mime_type": mime, "base64": data},
}


@pytest.mark.parametrize("shape", FILES)
def test_a_text_file_in_a_message_is_read_like_text(shape):
    file = FILES[shape]
    got = redact_structure([{"role": "user", "content": [
        file("text/csv", _b64(TEXT)), file("application/json; charset=utf-8", _b64('{"ssn": "%s"}' % SSN)),
        file("application/pdf", _b64(f"%PDF {SSN}"))]}], "llm", PlaceholderMap())
    assert got[0]["content"] == [
        file("text/csv", _b64("SSN <SSN_1>")),
        file("application/json; charset=utf-8", _b64('{"ssn": "<SSN_1>"}')),
        file("application/pdf", _b64(f"%PDF {SSN}"))]


@pytest.mark.parametrize("part", [
    *(file("application/pdf", "////+14155550123") for file in FILES.values()),
    {"type": "image", "mime_type": "image/png", "base64": "////+14155550123"},
    {"type": "audio", "mime_type": "audio/wav", "base64": "////+14155550123"},
    {"type": "video", "mime_type": "video/mp4", "base64": "////+14155550123"},
    {"type": "image_url", "image_url": {"url": "data:image/png;base64,////+14155550123"}},
    {"type": "image", "source": {"type": "base64", "media_type": "image/png",
                                 "data": "////+14155550123"}},
])
def test_images_and_other_files_are_not_changed(part):
    """Base64 of an image has something that looks like a phone number every
    few hundred kilobytes. A change there breaks the picture."""
    assert "+14155550123" not in redact_structure("call ////+14155550123", "llm", PlaceholderMap())
    message = {"role": "user", "content": [part, {"type": "text", "text": TEXT}]}
    got = redact_structure([message], "llm", PlaceholderMap())
    assert got == [{"role": "user", "content": [part, {"type": "text", "text": "SSN <SSN_1>"}]}]


@pytest.mark.parametrize("text, want", [
    (TEXT, "SSN <SSN_1>"), (SSN, "<SSN_1>"), ("+14155550123", "<PHONE_1>"),
    (_b64("nothing in it"), _b64("nothing in it")), ("", ""),
])
def test_text_under_a_file_key_that_is_no_base64(text, want):
    part = {"type": "file", "mime_type": "text/plain", "data": text}
    assert redact_structure(part, "llm", PlaceholderMap()) == {**part, "data": want}
