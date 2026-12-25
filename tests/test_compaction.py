"""Summaries that the provider writes of a long conversation (compaction).

A summary stands for the messages before it, so the model can know a
placeholder that is in no message of the request any more. Claude's summary
on demand is signed: it has to go back exactly as it came, and the messages
behind it exactly as they were. OpenAI's is encrypted.

The fake APIs here apply the documented rules."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import re

import pytest

from taintward.sdk.integrations import Ward
from taintward.sdk.vault import MemoryVault

anthropic = pytest.importorskip("anthropic")
openai = pytest.importorskip("openai")

from tests.test_stored_conversations import (  # noqa: E402
    REQUEST,
    Responses,
    ThreadApi,
    _clients,
    _openai,
    needs_threads,
)
from tests.test_thinking_history import (  # noqa: E402
    TOOLS,
    Api,
    T,
    U,
    X,
    _content,
    _read_sse,
    _sse,
    hx,
    misfit,
    result,
    user,
)
from tests.wire import another_process, pydantic_ai_openai  # noqa: E402

BOB, ALICE, CAROL = RAW = ("bob@example.com", "alice@example.com", "carol@example.com")
LINE = "Copy each placeholder exactly"
MADE_UP = "234-12-1235"  # looks like private data, but the model wrote it


# One run around all requests, none, or one for each request, as in a web server.
RUNS = ["run", "no run", "many runs"]


def _ward(run):
    return Ward(placeholder_vault=MemoryVault()) if run == "many runs" else Ward()


def _runs(ward, run):
    return ward.run("test") if run == "run" else contextlib.nullcontext()


def _turn(ward):
    return ward.run("turn", conversation_id="chat 7") if ward.placeholder_vault is not None else contextlib.nullcontext()


@pytest.fixture(autouse=True)
def nothing_remembered(monkeypatch):
    """The tests send the same messages. One must not know what another sent."""
    another_process(monkeypatch)


# --- Claude -------------------------------------------------------------------


def C(text):
    return {"type": "compaction", "content": text}


class Summaries(Api):
    """A Messages API that writes summaries. One that was asked for is
    signed. It is the first block of the next requests, and the thinking
    behind it can be from before it or from after it. One that comes at a
    token threshold has no signature. Everything before it is ignored."""

    def __init__(self, *answers: list):
        super().__init__(*answers)
        # The summary, and the messages that it replaced: as they were, and
        # with the ones that an earlier summary had replaced.
        self.signed: dict[str, tuple[dict, list[list]]] = {}

    def answer(self, body: dict) -> tuple[int, dict]:
        self.bodies.append(body)
        messages, others = body["messages"], []
        places = [(i, j) for i, m in enumerate(messages) for j, b in enumerate(_content(m))
                  if b["type"] == "compaction"]
        if places:
            i, j = places[-1]
            blocks = _content(messages[i])
            block = {k: v for k, v in blocks[j].items() if k != "cache_control" and v is not None}
            if "signature" in block:
                if places != [(0, 0)]:
                    return self._refuse("compaction_block_misplaced")
                was, earlier = self.signed.get(block["signature"], (None, []))
                if block != was:
                    return self._refuse(f"compaction_content_mismatch: {block} was {was}")
                rest = [{**messages[0], "content": blocks[1:]}] if blocks[1:] else []
                others = [[*replaced, *rest, *messages[1:]] for replaced in earlier]
            else:
                messages = [{**messages[i], "content": blocks[j:]}, *messages[i + 1:]]
        wrong = misfit(body, messages, *others)
        if wrong:
            return self._refuse(wrong)
        status, answer = self._next(body, messages)
        if body.get("compaction"):
            [block] = answer["content"]
            block["signature"] = f"signature-{len(self.bodies)}"
            self.signed[block["signature"]] = (dict(block), [messages, *others])
            answer["stop_reason"] = "compaction"
        return status, answer

    def lines(self) -> list:
        """Where the line for the model is in each request."""
        return [[*(["system"] if LINE in json.dumps(b["system"]) else []),
                 *(i for i, m in enumerate(b["messages"]) if LINE in json.dumps(m))] for b in self.bodies]

    def check(self, requests: int, raw=RAW) -> None:
        assert self.errors == []
        assert len(self.bodies) == requests and not self.answers
        assert not any(v in json.dumps(self.bodies) for v in raw)


class Chat:
    """An application that keeps the history of a conversation itself."""

    def __init__(self, ward, api, how="create"):
        cls = anthropic.AsyncAnthropic if how == "async" else anthropic.Anthropic
        http = (hx.AsyncClient if how == "async" else hx.Client)(transport=hx.MockTransport(api))
        self.client = ward.protect_anthropic(cls(api_key="t", base_url="http://fake.local", max_retries=0,
                                                 http_client=http)).beta.messages
        self.ward, self.how = ward, how
        self.messages: list = []

    def ask(self, **request):
        with _turn(self.ward):
            return self._ask({"model": "claude-test", "max_tokens": 9, "system": "You help.", "tools": TOOLS,
                              **request})

    def _ask(self, request):
        if self.how == "async":
            return asyncio.run(self.client.create(**request))
        if self.how == "create":
            return self.client.create(**request)
        with self.client.stream(**request) as s:
            return s.get_final_message()

    def say(self, message, **more) -> str:
        """Send a message. Returns the text of the answer."""
        self.messages.append(message)
        r = self.ask(messages=self.messages, **more)
        self.messages.append(self.stored(r))
        return "".join(b.text for b in r.content if b.type == "text")

    def summarize(self, messages, **more):
        r = self.ask(messages=messages, compaction={"type": "summarize", **more})
        assert r.stop_reason == "compaction"
        return self.stored(r)

    def stored(self, r) -> dict:
        blocks = r.content if self.how == "create" else [b.to_dict() for b in r.content]
        return {"role": "assistant", "content": blocks}


def _summary(message) -> str:
    [block] = message["content"] if isinstance(message, dict) else message.content
    return block["content"] if isinstance(block, dict) else block.content


class LangChain(Chat):
    def __init__(self, ward, api, how):
        lc = pytest.importorskip("langchain_anthropic")
        model = lc.ChatAnthropic(model="claude-test", api_key="t", max_tokens=9, max_retries=0,
                                 betas=["compact-2026-01-12"])
        model.__dict__["_client"] = anthropic.Anthropic(
            api_key="t", base_url="http://fake.local", max_retries=0,
            http_client=hx.Client(transport=hx.MockTransport(api)))
        self.model = ward.protect_langchain_model(model).bind_tools(TOOLS)
        self.ward, self.how = ward, how
        self.messages: list = []

    def _ask(self, messages, **more):
        from langchain_core.messages import (
            BaseMessage,
            HumanMessage,
            SystemMessage,
            ToolMessage,
        )
        messages = [SystemMessage("You help."), *(
            m if isinstance(m, BaseMessage) else
            ToolMessage(m["content"][0]["content"], tool_call_id=m["content"][0]["tool_use_id"])
            if m["content"][0]["type"] == "tool_result" else HumanMessage(m["content"]) for m in messages)]
        if "stream" not in self.how:
            return self.model.invoke(messages, **more)
        chunks = list(self.model.stream(messages, **more))
        return chunks[0] + chunks[1:]

    def ask(self, messages, **more):
        with _turn(self.ward):
            return self._ask(messages, **more)

    def say(self, message, **more):
        self.messages.append({**message, "content": _content(message)})
        r = self.ask(self.messages, **more)
        self.messages.append(r)
        return r.content if isinstance(r.content, str) else "".join(b.get("text", "") for b in r.content)

    def summarize(self, messages, **more):
        r = self.ask(messages, compaction={"type": "summarize", **more})
        assert r.response_metadata["stop_reason"] == "compaction"
        return r


class LiteLLM(Chat):
    """The Messages API of LiteLLM, or its proxy's for a client of that."""

    def __init__(self, ward, api, how):
        litellm = pytest.importorskip("litellm")
        from taintward.sdk.integrations.litellm import (
            TaintwardGuardrail,
            protect_litellm,
        )

        class Module:  # not the real one: that would stay patched
            anthropic_messages = staticmethod(litellm.anthropic_messages)
        self.api, self.module = api, protect_litellm(Module, ward=ward)
        self.guard = TaintwardGuardrail(ward=ward, guardrail_name="taintward")
        self.ward, self.how = ward, how
        self.messages: list = []

    async def _send(self, request):
        import httpx
        from litellm.llms.custom_httpx.http_handler import AsyncHTTPHandler
        if "proxy" not in self.how:
            http = AsyncHTTPHandler()
            http.client = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: self.api(r, httpx)))
            try:
                r = await self.module.anthropic_messages(client=http, api_key="t", api_base="http://fake.local", **{
                    **request, "model": "anthropic/claude-test"})
                return [c async for c in r] if request["stream"] else r
            except ImportError as e:
                pytest.skip(f"LiteLLM needs the packages of its proxy for it: {e}")
        data = await self.guard.async_pre_call_hook(
            None, None, {**request, "model": "claude-test", "litellm_metadata": {}}, "anthropic_messages")
        status, answer = self.api.answer({k: v for k, v in data.items() if k not in ("litellm_metadata", "stream")})
        assert status == 200, answer
        if not request["stream"]:
            return await self.guard.async_post_call_success_hook(data, None, answer)

        async def provider():
            yield _sse(answer).encode()
        return [c async for c in self.guard.async_post_call_streaming_iterator_hook(None, provider(), data)]

    def _ask(self, request):
        request = json.loads(json.dumps({**request, "stream": "stream" in self.how}))
        r = asyncio.run(self._send(request))
        blocks = _read_sse(b"".join(r).decode()) if request["stream"] else r["content"]
        return {"role": "assistant", "content": blocks}

    def say(self, message, **more):
        self.messages.append(message)
        self.messages.append(self.ask(messages=self.messages, **more))
        return "".join(b.get("text", "") for b in self.messages[-1]["content"])

    def summarize(self, messages, **more):
        r = self.ask(messages=messages, compaction={"type": "summarize", **more})
        assert [b["type"] for b in r["content"]] == ["compaction"]
        return r


def _chat(ward, api, how):
    return (LangChain if "langchain" in how else LiteLLM if "litellm" in how else Chat)(ward, api, how)


needs_summaries = pytest.mark.skipif(
    "compaction" not in inspect.signature(anthropic.Anthropic(api_key="t").beta.messages.create).parameters,
    reason="this anthropic version has no summaries on demand")
HOWS = ["create", "stream", "async", "langchain", "langchain stream", "litellm", "litellm stream",
        "litellm proxy", "litellm proxy stream"]


@needs_summaries
@pytest.mark.parametrize("run", RUNS)
@pytest.mark.parametrize("how", HOWS)
def test_a_summary_on_demand(how, run):
    """The summary names the second value first, and has text in it that
    would not come out the same way if it was read again."""
    if how == "langchain stream":
        pytest.skip("LangChain drops a summary that comes whole in a stream")
    api = Summaries(
        [X("Hello <EMAIL_1>.")], [X("I wrote to <EMAIL_2>.")],
        [C(f"They wrote to <EMAIL_2>. The user is <EMAIL_1>, or EMAIL_1. An SSN looks like {MADE_UP}.")],
        [T(), X("You are <EMAIL_1>, that was <EMAIL_2>.")],
        [T("It is <EMAIL_1>."), X("<EMAIL_3> is new. You are <EMAIL_1>.")],
        [X("Bye <EMAIL_1>.")])
    ward = _ward(run)
    chat = _chat(ward, api, how)
    with _runs(ward, run):
        assert chat.say(user(f"I am {BOB}")) == f"Hello {BOB}."
        assert chat.say(user(f"Write to {ALICE}")) == f"I wrote to {ALICE}."
        summary = chat.summarize(chat.messages)
        assert _summary(summary) == \
            f"They wrote to {ALICE}. The user is {BOB}, or EMAIL_1. An SSN looks like {MADE_UP}."
        chat.messages = [summary]
        assert chat.say(user("Who am I?")) == f"You are {BOB}, that was {ALICE}."
        assert chat.say(user(f"Write to {CAROL}")) == f"{CAROL} is new. You are {BOB}."
        assert chat.say(user("Bye")) == f"Bye {BOB}."
    api.check(6)
    assert api.lines() == [["system"]] * 6  # it was there from the start
    assert len({b["system"] for b in api.bodies}) == 1


@needs_summaries
@pytest.mark.parametrize("run", RUNS)
@pytest.mark.parametrize("cut", [3, 4, 5, 6, 7, 8])
@pytest.mark.parametrize("ask", [f"Look for 234121999, I am {BOB}.", "Look for 234121999."])
def test_messages_behind_the_summary_stay_as_they_were(ask, cut, run):
    """Recent messages can be kept word for word, with their thinking. The
    number is no private data before the fourth question gives it away."""
    api = Summaries(
        [T(), U("t1", id=1)],
        [T("EMAIL_2 it is"), X("It is alice.")],
        [T(), X("Do you mean 234121999?")],
        [T(), X("<SSN_1> it is.")],
        [C("They look for <SSN_1>." if cut > 6 else "They look for something.")],
        [T(), X("Fine, <SSN_1>.")], [T(), X("Yes, <SSN_1>.")], [X("Bye.")])
    ward = _ward(run)
    chat = Chat(ward, api)
    with _runs(ward, run):
        for message in (user(ask), result("t1", json.dumps({"email": ALICE})), user("Thanks"),
                        user('{"ssn": "234121999"}')):
            chat.say(message)
        chat.messages = [chat.summarize(chat.messages[:cut]), *chat.messages[cut:]]
        assert chat.say(user("Go on")) == "Fine, 234121999."
        assert chat.say(user("Sure?")) == "Yes, 234121999."
        chat.say(user("Bye"))
    api.check(8)


@needs_summaries
@pytest.mark.parametrize("run", RUNS)
@pytest.mark.parametrize("kept", [0, 1, 2, 3])
def test_the_line_for_the_model_comes_again(kept, run):
    """The first value came from a tool, so the line was behind that result,
    and the summary has replaced it. It goes behind the first new message."""
    api = Summaries(
        [T(), U("t1", id=1)], [T(), X("It is <EMAIL_1>.")], [T(), X("Yes.")], [C("It is <EMAIL_1>.")],
        [T(), X("Yes, <EMAIL_1>.")], [T(), X("Yes.")], [X("Yes.")])
    ward = _ward(run)
    chat = Chat(ward, api)
    with _runs(ward, run):
        for message in (user("Look up customer 42."), result("t1", f"mail: {BOB}"), user("Sure?")):
            chat.say(message)
        cut = len(chat.messages) - kept
        chat.messages = [chat.summarize(chat.messages[:cut]), *chat.messages[cut:]]
        assert chat.say(user("Really?")) == f"Yes, {BOB}."
        chat.say(user("Really, really?"))
        chat.say(user("Good"))
    api.check(7)
    assert api.lines() == [[], [2], [2], [2], [kept + 1], [kept + 1], [kept + 1]]


class Counting(Summaries):
    """Also counts the tokens of a request."""

    def __init__(self, *answers):
        super().__init__(*answers)
        self.counted: list[dict] = []

    def __call__(self, request, lib=hx):
        if not request.url.path.endswith("/count_tokens"):
            return super().__call__(request, lib)
        self.counted.append(json.loads(request.content))
        return lib.Response(200, json={"input_tokens": 1})


@needs_summaries
@pytest.mark.parametrize("run", RUNS)
def test_tokens_are_counted_before_each_request(run):
    """Counting changes nothing: the line for the model comes with the
    request after it, and stays there."""
    api = Counting(
        [T(), U("t1", id=1)], [T(), X("It is <EMAIL_1>.")], [C("It is <EMAIL_1>.")],
        [T(), X("Yes, <EMAIL_1>, and <EMAIL_2>.")], [T(), X("To <EMAIL_2>.")])
    ward = _ward(run)
    chat = Chat(ward, api)

    def say(message):
        with _turn(ward):
            chat.client.count_tokens(model="claude-test", system="You help.", tools=TOOLS,
                                     messages=[*chat.messages, message])
        return chat.say(message)

    with _runs(ward, run):
        say(user("Look up customer 42."))
        say(result("t1", f"mail: {BOB}"))
        chat.messages = [chat.summarize(chat.messages)]
        assert say(user(f"Really? And {ALICE}?")) == f"Yes, {BOB}, and {ALICE}."
        assert say(user("To whom?")) == f"To {ALICE}."
    api.check(5)
    assert api.lines() == [[], [2], [2], [1], [1]]
    assert len(api.counted) == 4 and not any(v in json.dumps(api.counted) for v in RAW)


@needs_summaries
@pytest.mark.parametrize("run", RUNS)
def test_two_summaries_and_a_question_in_the_same_message(run):
    """The block can be the first part of the user's message. The next
    summary replaces it."""
    api = Summaries(
        [X("Hello <EMAIL_1>.")], [C("It is <EMAIL_1>.")], [T(), X("Hi <EMAIL_1>, I wrote to <EMAIL_2>.")],
        [C("<EMAIL_1> wrote to <EMAIL_2>.")], [T(), X("To <EMAIL_2>.")], [X("You are <EMAIL_1>.")])
    ward = _ward(run)
    chat = Chat(ward, api)

    def go_on(text):
        [block] = chat.summarize(chat.messages)["content"]
        chat.messages = []
        return chat.say({"role": "user", "content": [block, X(text)]})

    with _runs(ward, run):
        chat.say(user(f"I am {BOB}"))
        assert go_on(f"Write to {ALICE}") == f"Hi {BOB}, I wrote to {ALICE}."
        assert go_on("To whom?") == f"To {ALICE}."
        assert chat.say(user("Who am I?")) == f"You are {BOB}."
    api.check(6)


@needs_summaries
@pytest.mark.parametrize("run", RUNS)
def test_a_placeholder_that_is_no_value(run):
    """The user wrote the first one, the model made up the second. No value
    gets their names, also when only the summary has them."""
    api = Summaries(
        [X("Do you mean <EMAIL_2>?"), T()], [C("They ask what <EMAIL_1> means, I said <EMAIL_2>.")],
        [T(), X("You are <EMAIL_3>, not <EMAIL_1> or <EMAIL_2>.")])
    ward = _ward(run)
    chat = Chat(ward, api)
    with _runs(ward, run):
        chat.say(user("What does <EMAIL_1> mean?"))
        chat.messages = [chat.summarize(chat.messages)]
        assert chat.say(user(f"I am {BOB}")) == f"You are {BOB}, not <EMAIL_1> or <EMAIL_2>."
    api.check(3)


EDIT = {"context_management": {"edits": [{"type": "compact_20260112"}]}}


@pytest.mark.parametrize("run", RUNS)
@pytest.mark.parametrize("keeps", ["all messages", "from the summary on"])
@pytest.mark.parametrize("how", HOWS)
def test_a_summary_at_a_threshold(how, keeps, run):
    api = Summaries(
        [T(), U("t1", id=1)], [T(), X("I wrote to <EMAIL_2>, not to <EMAIL_1>.")],
        [C("They wrote to <EMAIL_2>. The user is <EMAIL_1>."), T("First <EMAIL_2>"), X("Hello <EMAIL_1>.")],
        [T(), X("To <EMAIL_2>.")], [T(), X("<EMAIL_3> is new, <EMAIL_2> is not.")], [X("Bye <EMAIL_1>.")])
    ward = _ward(run)
    chat = _chat(ward, api, how)
    with _runs(ward, run):
        for message in (user("Look up customer 42."), result("t1", f"The boss is {ALICE}, the user is {BOB}")):
            chat.say(message, **EDIT)
        assert chat.say(user("Who am I?"), **EDIT) == f"Hello {BOB}."
        if keeps == "from the summary on":
            del chat.messages[:-1]
        assert chat.say(user("To whom?"), **EDIT) == f"To {ALICE}."
        assert chat.say(user(f"Write to {CAROL}"), **EDIT) == f"{CAROL} is new, {ALICE} is not."
        assert chat.say(user("Bye"), **EDIT) == f"Bye {BOB}."
    api.check(6)
    at = 1 if keeps == "from the summary on" else 6
    assert [n[-1:] for n in api.lines()] == [[], [2], [2], [at], [at], [at]]


def test_the_block_of_a_stream_has_the_real_values():
    """An application that puts the events together itself. The text of a
    summary comes in one event."""
    api = Summaries([C("It is <EMAIL_1>."), X("Hello <EMAIL_1>.")])
    ward = Ward()
    client = Chat(ward, api).client
    events = [e for e in client.create(model="claude-test", max_tokens=9, stream=True, **EDIT,
                                       messages=[user(f"I am {BOB}")]) if e.type == "content_block_delta"]
    assert [e.delta.content for e in events if e.delta.type == "compaction_delta"] == [f"It is {BOB}."]
    assert "".join(e.delta.text for e in events if e.delta.type == "text_delta") == f"Hello {BOB}."


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "stream"])
def test_the_summary_in_an_answer_of_litellm(stream):
    """``completion()`` shows it to the application next to the answer."""
    litellm = pytest.importorskip("litellm")
    from litellm.llms.custom_httpx.http_handler import HTTPHandler

    from taintward.sdk.integrations.litellm import protect_litellm

    class Module:  # not the real one: that would stay patched
        completion = staticmethod(litellm.completion)
    api = Summaries([C("They wrote to <EMAIL_2>. The user is <EMAIL_1>."), X("Hello <EMAIL_2>.")])
    http = HTTPHandler()
    import httpx
    http.client = httpx.Client(transport=httpx.MockTransport(lambda r: api(r, httpx)))
    r = protect_litellm(Module, ward=Ward()).completion(
        model="anthropic/claude-test", api_key="t", api_base="http://fake.local", client=http, max_tokens=9,
        messages=[user(f"I am {BOB}"), user(f"Write to {ALICE}")], stream=stream)
    parts = [c.choices[0].delta for c in r] if stream else [r.choices[0].message]
    assert "".join(p.content or "" for p in parts) == f"Hello {ALICE}."
    seen = [p.provider_specific_fields for p in parts if getattr(p, "provider_specific_fields", None)]
    blocks = [f["compaction_blocks"] for f in seen if f.get("compaction_blocks")]
    assert blocks[-1][0]["content"] == f"They wrote to {ALICE}. The user is {BOB}."
    assert "<EMAIL" not in json.dumps(seen)
    assert not any(v in json.dumps(api.bodies) for v in RAW)


@pytest.mark.parametrize("field", [
    {"compaction": {"type": "summarize", "instructions": f"Keep what {BOB} said"}},
    {"context_management": {"edits": [{"type": "clear_tool_uses_20250919", "exclude_tools": ["lookup"]}, {
        "type": "compact_20260112", "trigger": {"type": "input_tokens", "value": 150000},
        "instructions": f"Keep what {BOB} said"}]}}], ids=["on demand", "threshold"])
def test_the_instructions_for_a_summary_are_redacted(field):
    api, ward = Summaries([C("ok")]), Ward()
    Chat(ward, api).client.create(model="claude-test", max_tokens=9, messages=[user("Hello")], extra_body=field)
    [(name, value)] = field.items()
    assert api.bodies[0][name] == json.loads(json.dumps(value).replace(BOB, "<EMAIL_1>"))


class ThreadSummaries(ThreadApi, Summaries):
    """A thread takes no request for a summary. At a threshold it ends with
    the summary, and does not store it."""

    def answer(self, body: dict) -> tuple[int, dict]:
        if body.get("thread") and body.get("compaction"):
            return 400, {"type": "error", "error": {
                "type": "invalid_request_error", "message": "not in a thread",
                "details": {"error_code": "thread_unsupported_request", "unsupported": ["compaction"]}}}
        status, answer = super().answer(body)
        if status == 200 and any(b["type"] == "compaction" for b in answer["content"]):
            self.kept.pop(answer["id"], None)
        return status, answer


@needs_summaries
@needs_threads
@pytest.mark.parametrize("run", RUNS)
@pytest.mark.parametrize("threads", [False, True], ids=["alone", "thread"])
def test_the_tool_runner(threads, run):
    """It asks for the summary itself, and goes on from it. By default it
    uses a thread, until the provider refuses that request in one."""
    api = ThreadSummaries(
        [T(), U("t1", id="42")], [C("They ask for customer 42. It is <EMAIL_1>.")],
        [T(), U("t2", id="<EMAIL_1>")], [T(), X("It is <EMAIL_1>.")])
    ward, got = _ward(run), []

    @anthropic.beta_tool
    def lookup(id: str) -> str:
        """Look something up."""
        got.append(id)
        runner.compact_before_next_turn() if len(got) == 1 else None
        return f"mail: {BOB}"

    with _runs(ward, run):
        runner = Chat(ward, api).client.tool_runner(
            model="claude-test", max_tokens=9, tools=[lookup], messages=[user("Look up customer 42.")],
            betas=["compact-2026-09-04"], **({} if threads else {"thread": False}))
        *_, last = runner
    assert last.content[-1].text == f"It is {BOB}." and got == ["42", BOB]
    api.check(4)
    assert bool(api.sent[0].get("thread")) is threads


@needs_threads
@pytest.mark.parametrize("run", RUNS)
def test_a_threshold_in_a_thread(run):
    """The answer is only the summary. The next request starts a new thread
    with it, and the one after that goes on there."""
    api = ThreadSummaries(
        [T(), X("Hello <EMAIL_1>.")], [C("<EMAIL_2> is the boss of <EMAIL_1>.")],
        [T(), X("Your boss is <EMAIL_2>.")], [T(), X("<EMAIL_3> is new, you are <EMAIL_1>.")])
    ward = _ward(run)
    client = Chat(ward, api).client
    more = {k: v for k, v in REQUEST.items() if k not in ("system", "tools")}

    def create(**request):
        with _turn(ward):
            return client.create(**request)

    with _runs(ward, run):
        r = create(**REQUEST, **EDIT, thread={"type": "create"}, messages=[user(f"I am {BOB}")])
        r = create(**more, **EDIT, thread={"type": "continue", "previous_message_id": r.id},
                   messages=[user(f"My boss is {ALICE}")])
        assert r.content[0].content == f"{ALICE} is the boss of {BOB}."
        r = create(**REQUEST, **EDIT, thread={"type": "create"},
                   messages=[{"role": "assistant", "content": r.content}, user("Who is my boss?")])
        assert r.content[-1].text == f"Your boss is {ALICE}."
        r = create(**more, **EDIT, thread={"type": "continue", "previous_message_id": r.id},
                   messages=[user(f"Write to {CAROL}")])
        assert r.content[-1].text == f"{CAROL} is new, you are {BOB}."
    api.check(4)
    assert api.lines() == [["system"]] * 4


@needs_summaries
def test_a_summary_of_another_process(monkeypatch):
    """It is not remembered here, so it is read like all other text."""
    api, ward = Summaries([X("Hello <EMAIL_1>.")], [C("It is <EMAIL_1>.")], [X("You are <EMAIL_1>.")]), Ward()
    chat = Chat(ward, api)
    chat.say(user(f"I am {BOB}"))
    summary = chat.summarize(chat.messages)
    another_process(monkeypatch)
    summary = {"role": "assistant", "content": [b.to_dict() for b in summary["content"]]}
    chat = Chat(Ward(), api)
    chat.messages = [summary]
    assert chat.say(user("Who am I?")) == f"You are {BOB}."  # the same number again: one value
    api.check(3)


@pytest.fixture(params=["one process", "a new process for each request"])
def next_process(request, monkeypatch):
    """What a web server with several workers does between two requests. Only
    the vault is there in all of them."""
    return lambda: another_process(monkeypatch) if request.param != "one process" else None


@needs_summaries
@pytest.mark.parametrize("gone", ["a summary has replaced it", "the application left it out"])
def test_a_value_that_only_its_key_gave_away(next_process, gone):
    """Nothing shows what the number is once that message is gone. The vault
    knows it from the earlier run."""
    number, summary = "234121999", gone.startswith("a summary")
    api = Summaries(*([[C("A customer, <SSN_1>.")]] if summary else []), [*[T()] * summary, X("Noted: <SSN_1>.")],
                    [*[T()] * summary, X("It is <SSN_1>.")])
    chat = Chat(_ward("many runs"), api)
    first = user(f'{{"ssn": "{number}"}}')
    if summary:
        summary = chat.summarize([first])
        next_process()
    assert chat.say(first) == f"Noted: {number}."
    next_process()
    chat.messages = [summary, chat.messages[1]] if summary else []
    assert chat.say(user(f"Is it {number}?")) == f"It is {number}."
    api.check(len(api.bodies), raw=[number])


@needs_summaries
def test_a_value_that_is_recognized_later(next_process):
    """The number went out at first, because nothing showed what it is. In
    front of a thinking block it has to stay like that. Later ones are hidden."""
    number = "234121999"
    api = Summaries([T(), U("t1", id=1)], [T(), X("I see <SSN_1>.")], [T(), X("Yes, <SSN_1>.")])
    chat = Chat(_ward("many runs"), api)
    chat.say(user(f"Look for {number}."))
    next_process()
    assert chat.say(result("t1", f'{{"ssn": "{number}"}}')) == f"I see {number}."
    next_process()
    assert chat.say(user(f"Do you know {number}?")) == f"Yes, {number}."
    api.check(3, raw=[])
    assert [json.dumps(b["messages"]).count(number) for b in api.bodies] == [1, 1, 1]


@needs_summaries
@pytest.mark.parametrize("run", RUNS)
def test_a_summary_up_to_a_message_that_was_not_sent(run):
    """It is made in the background, and the user adds something to the same
    turn. The line for the model stays where the summary was asked for."""
    api = Summaries([U("t1", id=1)], [C("Customer 1 is <EMAIL_1>.")], [T(), X("Found <EMAIL_1>.")],
                    [T(), X("Yes, <EMAIL_1>.")])
    ward = _ward(run)
    chat = Chat(ward, api)
    with _runs(ward, run):
        chat.say(user("Look for customer 1"))
        chat.messages.append(result("t1", BOB))
        summary = chat.summarize(chat.messages)
        assert chat.say(user("Be quick")) == f"Found {BOB}."
        chat.messages = [summary, *chat.messages[3:]]
        assert chat.say(user("Is that right?")) == f"Yes, {BOB}."
    api.check(4)
    assert api.lines() == [[], [2], [2], [3]]


@needs_summaries
@pytest.mark.parametrize("vault", [False, True])
def test_a_summary_of_an_earlier_run(vault, caplog, monkeypatch):
    """A run that has ended has no values any more. But the summary has them,
    the way the application got it. It still goes back as the model wrote it."""
    from taintward.sdk.integrations import _history
    monkeypatch.setattr(_history, "_warned", [])
    api = Summaries([X("Hello <EMAIL_1>.")], [C("<EMAIL_1> has a boss, <EMAIL_2>.")], [X("You are <EMAIL_1>.")])
    ward = Ward(placeholder_vault=MemoryVault() if vault else None)
    chat = Chat(Ward(), api)
    chat.client = Chat(ward, api).client
    with ward.run("one", conversation_id="chat 7"):
        chat.say(user(f"I am {BOB}"))
        chat.messages = [chat.summarize([*chat.messages, user(f"My boss is {ALICE}")])]
    with ward.run("two", conversation_id="chat 7"):
        assert chat.say(user("Who am I?")) == f"You are {BOB}."
    assert "placeholder_vault" not in caplog.text  # a warning that something is lost
    assert not any(v in json.dumps(api.bodies) for v in RAW)


# --- OpenAI -------------------------------------------------------------------


class Compacting(Responses):
    """A Responses API with encrypted items: summaries (``responses.compact``,
    or at a threshold) and reasoning. The model reads what is in them."""

    def __init__(self, *answers):
        super().__init__(*answers)
        self.sealed: dict[str, str] = {}

    def seal(self, kind: str, text: str) -> dict:
        token = f"gAAAA-{len(self.sealed)}"
        self.sealed[token] = text
        return {"id": f"{kind}_{len(self.sealed)}", "type": kind, "encrypted_content": token,
                **({"summary": []} if kind == "reasoning" else {})}

    def read(self, item):
        return self.sealed.get(item.get("encrypted_content"), item)

    def __call__(self, request):
        body = json.loads(request.content)
        items = [self.read(i) for i in body["input"]] if isinstance(body["input"], list) else [body["input"]]
        self.sent.append(body)
        self.seen.append({"instructions": body.get("instructions"), "input": items})
        output = self.answers.pop(0)(self, _names(items))
        answer = {"id": f"resp_{len(self.sent)}", "created_at": 1, "output": output,
                  "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2,
                            "input_tokens_details": {"cached_tokens": 0},
                            "output_tokens_details": {"reasoning_tokens": 0}}}
        if request.url.path.endswith("/compact"):
            return hx.Response(200, json={**answer, "object": "response.compaction"})
        answer = {**answer, "object": "response", "model": "m", "status": "completed",
                  "parallel_tool_calls": True, "tool_choice": "auto", "tools": [], "store": False}
        if not body.get("stream"):
            return hx.Response(200, json=answer)
        events = [{"type": "response.created", "response": {**answer, "status": "in_progress", "output": []}}]
        for n, item in enumerate(output):
            text = [{"type": "response.output_text.delta", "delta": c["text"][k:k + 4], "logprobs": [],
                     "item_id": item["id"], "output_index": n, "content_index": 0}
                    for c in item.get("content") or [] if item["type"] == "message" for k in range(0, len(c["text"]), 4)]
            for i, part in enumerate(item.get("summary") or []):
                at = {"item_id": item["id"], "output_index": n, "summary_index": i}
                text += [{"type": "response.reasoning_summary_part.added", "part": {**part, "text": ""}, **at},
                         {"type": "response.reasoning_summary_text.delta", "delta": part["text"], **at},
                         {"type": "response.reasoning_summary_text.done", "text": part["text"], **at},
                         {"type": "response.reasoning_summary_part.done", "part": part, **at}]
            events += [{"type": "response.output_item.added", "output_index": n, "item": item}, *text,
                       {"type": "response.output_item.done", "output_index": n, "item": item}]
        events.append({"type": "response.completed", "response": answer})
        return hx.Response(200, headers={"content-type": "text/event-stream"}, content="".join(
            f"event: {e['type']}\ndata: {json.dumps({**e, 'sequence_number': n})}\n\n"
            for n, e in enumerate(events)).encode())


def _names(items) -> list[str]:
    return list(dict.fromkeys(re.findall(r"<EMAIL_\d+>", json.dumps(items))))


def _says(text):
    return {"id": "o", "type": "message", "role": "assistant", "status": "completed",
            "content": [{"type": "output_text", "text": text, "annotations": []}]}


def _call(**args):
    return {"id": "f", "type": "function_call", "call_id": "c1", "name": "lookup", "status": "completed",
            "arguments": json.dumps(args)}


def _respond(client, stream, items, ward=None):
    with _turn(ward) if ward else contextlib.nullcontext():
        r = client.responses.create(model="m", input=items, store=False, stream=stream)
        if stream:
            *_, last = r
            r = last.response
    return r


@pytest.mark.parametrize("run", RUNS)
@pytest.mark.parametrize("stream", [False, True], ids=["create", "stream"])
@pytest.mark.parametrize("where", ["compact", "threshold"])
def test_an_encrypted_summary(where, stream, run):
    """The value of the tool result is only in the summary after that, and
    the next question brings a new value."""
    summary = "They wrote to {0[1]}. The user is {0[0]}."
    first = [lambda api, n: [_call(id=1)], lambda api, n: [
        *([api.seal("compaction", summary.format(n))] if where == "threshold" else []), _says(f"To {n[1]}.")]]
    if where == "compact":  # it gives the user's messages back, and the summary
        first.append(lambda api, n: [
            {"id": "u", "type": "message", "role": "user", "status": "completed",
             "content": [{"type": "input_text", "text": f"I am {n[0]}"}]}, api.seal("compaction", summary.format(n))])
    api = Compacting(*first, lambda api, n: [_says(f"{n[2]} is new. You wrote to {n[1]}, you are {n[0]}.")])
    ward = _ward(run)
    client = _openai(ward, api)
    with _runs(ward, run):
        items = [user(f"I am {BOB}")]
        r = _respond(client, stream, items, ward)
        items += [*r.output, {"type": "function_call_output", "call_id": "c1", "output": f"boss: {ALICE}"}]
        r = _respond(client, stream, items, ward)
        if where == "compact":
            with _turn(ward):
                r = client.responses.compact(model="m", input=[*items, *r.output])
            assert BOB in json.dumps(r.to_dict()) and "<EMAIL" not in json.dumps(r.to_dict())
            items = [*r.output]
        else:  # everything in front of the summary can be left out, but for the user's words
            items = [items[0], *r.output]
        r = _respond(client, stream, [*items, user(f"Now {CAROL}. Who is who?")], ward)
    # n: the names in the order that the model reads them
    got = r.output_text
    assert "<EMAIL" not in got
    assert got == f"{CAROL} is new. You wrote to {ALICE}, you are {BOB}."
    assert not any(v in json.dumps(api.sent) for v in RAW)
    names = _names(api.seen[-1]["input"])
    assert len(names) == 3  # nobody got the name of somebody else


@pytest.mark.parametrize("run", RUNS)
@pytest.mark.parametrize("stream", [False, True], ids=["invoke", "stream"])
def test_an_encrypted_summary_through_langchain(stream, run):
    """As above, with LangChain's messages. The application leaves out what the
    summary replaced."""
    lc = pytest.importorskip("langchain_openai")
    from langchain_core.messages import HumanMessage, ToolMessage
    api = Compacting(
        lambda api, n: [_call(id=1)],
        lambda api, n: [api.seal("compaction", f"They wrote to {n[1]}. The user is {n[0]}."), _says(f"To {n[1]}.")],
        lambda api, n: [_says(f"{n[2]} is new. You wrote to {n[1]}, you are {n[0]}.")])
    ward = _ward(run)
    model = lc.ChatOpenAI(model="m", api_key="t", use_responses_api=True, store=False, max_retries=0,
                          context_management=[{"type": "compaction", "compact_threshold": 1000}])
    model.root_client = _clients(api)[0]
    model = ward.protect_langchain_model(model)

    def ask(messages):
        with _turn(ward):
            if not stream:
                return model.invoke(messages)
            chunks = list(model.stream(messages))
            return chunks[0] + chunks[1:]
    with _runs(ward, run):
        messages = [HumanMessage(f"I am {BOB}")]
        messages.append(ask(messages))
        messages.append(ToolMessage(f"boss: {ALICE}", tool_call_id="c1"))
        r = ask(messages)
        assert r.text == f"To {ALICE}."
        assert [b["encrypted_content"] for b in r.content if b["type"] == "compaction"] == ["gAAAA-0"]
        r = ask([messages[0], r, HumanMessage(f"Now {CAROL}. Who is who?")])
    assert r.text == f"{CAROL} is new. You wrote to {ALICE}, you are {BOB}."
    assert not any(v in json.dumps(api.sent) for v in RAW)
    assert api.sent[-1]["context_management"] == [{"type": "compaction", "compact_threshold": 1000}]


@pytest.mark.parametrize("run", RUNS)
def test_the_names_in_encrypted_reasoning(run):
    """An application can leave out old messages. The reasoning that it sends
    back still has the old names in it."""
    def think(api, n):
        return [api.seal("reasoning", f"{n[0]} is the user, {n[1]} the boss."), _says(f"Ok, {n[1]}.")]
    api = Compacting(lambda api, n: [_says(f"Hello {n[0]}.")], think,
                     lambda api, n: [_says(" ".join(sorted(n, key=lambda x: int(x[7:-1]))))])
    ward = _ward(run)
    client = _openai(ward, api)
    with _runs(ward, run):
        items = [user(f"I am {BOB}")]
        items += [*_respond(client, False, items, ward).output, user(f"My boss is {ALICE}")]
        items += _respond(client, False, items, ward).output
        r = _respond(client, False, [*items[2:], user(f"Write to {CAROL}")], ward)  # without the first question
    assert r.output_text == f"{BOB} {ALICE} {CAROL}"


@pytest.mark.parametrize("run", ["run", "no run"])
def test_crewai_goes_on_from_its_reasoning(run):
    """``auto_chain_reasoning``: CrewAI keeps the encrypted reasoning, and sends
    it with the next messages."""
    LLM = pytest.importorskip("crewai").LLM
    api = Compacting(lambda api, n: [api.seal("reasoning", f"{n[0]} is the user."), _says(f"Hello {n[0]}")],
                     lambda api, n: [_says(" and ".join(n))])
    ward = Ward()
    llm = LLM(model="openai/gpt-5.2", api="responses", api_key="t", auto_chain_reasoning=True, store=False)
    llm._client = _clients(api)[0]
    llm = ward.protect_crewai_llm(llm)
    with _runs(ward, run):
        assert llm.call(f"I am {BOB}") == f"Hello {BOB}"
        assert llm.call([{"role": "user", "content": f"Write to {ALICE}"}]) == f"{BOB} and {ALICE}"
    assert not any(v in json.dumps(api.sent) for v in RAW)


@pytest.mark.parametrize("behind", ["nothing", "reasoning", "a text with the name"])
def test_an_encrypted_summary_of_another_process(behind, monkeypatch):
    """Nobody here knows who is in it, so no new value gets one of the names.
    That is so whatever comes behind the summary."""
    api = Compacting(lambda api, n: [api.seal("compaction", f"The user is {n[0]}, the boss {n[1]}.")],
                     lambda api, n: [api.seal("reasoning", "Hm."), _says("Ok.")] if behind == "reasoning"
                     else [_says(f"You are {n[0]}.")],
                     lambda api, n: [_says(" ".join(sorted(n, key=lambda x: int(x[7:-1]))))])
    if behind == "nothing":
        del api.answers[1]
    items = _openai(Ward(), api).responses.compact(model="m", input=[user(f"I am {BOB}, my boss is {ALICE}")]).output
    another_process(monkeypatch)
    if behind != "nothing":
        items = [*items, user("Who am I?")]
        items += _respond(_openai(Ward(), api), False, items).output
        another_process(monkeypatch)
    r = _respond(_openai(Ward(), api), False, [*items, user(f"Write to {CAROL}")])
    assert r.output_text == f"<EMAIL_1> <EMAIL_2> {CAROL}"


class ItemsById(Compacting):
    """A Responses API that keeps the items of its answers. A request can have
    just the id of one: of a message, or of the hidden reasoning."""

    def __init__(self, *answers):
        super().__init__(*answers)
        self.items: dict[str, object] = {}

    def keep(self, item, text=None):
        item = {**item, "id": f"item_{len(self.items)}"}
        self.items[item["id"]] = text or item
        return item

    def read(self, item):
        return item if item.get("content") else self.items[item["id"]]


@pytest.mark.parametrize("run", [*RUNS, "another process"])
@pytest.mark.parametrize("stream", [False, True], ids=["create", "stream"])
@pytest.mark.parametrize("by", ["reasoning", "item_reference", None])
def test_the_names_in_an_item_that_has_only_an_id(by, stream, run, monkeypatch):
    """The application leaves out old messages. The provider still has the item
    with this id, and the names of that time are in it. A run has the values
    of all of them, a single request only the ones that it shows."""
    def think(api, n):
        return [api.keep({"type": "reasoning", "summary": []}, f"{n[0]} is the user, {n[1]} the boss."),
                api.keep(_says(f"Ok, {n[1]}."))]
    api = ItemsById(lambda api, n: [api.keep(_says(f"Hello {n[0]}."))], think,
                    lambda api, n: [api.keep(_says(" ".join(sorted(n, key=lambda x: int(x[7:-1])))))])
    ward = _ward(run)

    def respond(items):
        with _turn(ward) if run == "many runs" else contextlib.nullcontext():
            r = _openai(ward, api).responses.create(model="m", input=items, stream=stream)
            return [*r][-1].response if stream else r
    with _runs(ward, run):
        items = [user(f"I am {BOB}")]
        items += [*respond(items).output, user(f"My boss is {ALICE}")]
        answer = respond(items).output
        if run == "another process":
            another_process(monkeypatch)
        if by != "reasoning":
            answer = [{"id": item.id, "type": by} if by else {"id": item.id} for item in answer]
        r = respond([*items[2:], *answer, user(f"Write to {CAROL}")])
    if run != "another process":
        assert r.output_text == f"{'<EMAIL_1>' if run == 'no run' else BOB} {ALICE} {CAROL}"
    elif by != "reasoning":
        assert r.output_text == f"<EMAIL_1> <EMAIL_2> {ALICE} {CAROL}"


def _with_langchain(ward, api, stream):
    ChatOpenAI = pytest.importorskip("langchain_openai").ChatOpenAI
    client = _clients(api)[0]
    model = ward.protect_langchain_model(ChatOpenAI(
        model="gpt-5.2", api_key="t", use_responses_api=True, root_client=client, client=client.chat.completions))

    def ask(talk, question):
        talk.append(("user", question))
        chunks = list(model.stream(talk)) if stream else [model.invoke(talk)]
        talk.append(chunks[0] + chunks[1:] if stream else chunks[0])
        return talk[-1].text
    return ask


def _with_llamaindex(ward, api, stream):
    OpenAIResponses = pytest.importorskip("llama_index.llms.openai").OpenAIResponses
    from llama_index.core.llms import ChatMessage
    if stream:
        pytest.skip("it leaves the reasoning out when it asks for a stream")
    llm = ward.protect_llamaindex_llm(OpenAIResponses(
        model="gpt-5.2", api_key="t", store=True, openai_client=_clients(api)[0]))

    def ask(talk, question):
        talk.append(ChatMessage(role="user", content=question))
        talk.append(llm.chat(talk).message)
        return talk[-1].content
    return ask


def _with_pydantic_ai(ward, api, stream):
    OpenAIResponsesModel = pydantic_ai_openai().OpenAIResponsesModel
    from pydantic_ai import Agent
    from pydantic_ai.providers.openai import OpenAIProvider
    agent = Agent(ward.protect_pydantic_ai_model(
        OpenAIResponsesModel("gpt-5.2", provider=OpenAIProvider(openai_client=_clients(api)[1]))))

    async def aask(talk, question):
        if stream:
            async with agent.run_stream(question, message_history=list(talk)) as r:
                output = await r.get_output()
        else:
            r = await agent.run(question, message_history=list(talk))
            output = r.output
        talk[:] = r.all_messages()
        return output
    return lambda talk, question: asyncio.run(aask(talk, question))


@pytest.mark.parametrize("run", ["run", "no run"])
@pytest.mark.parametrize("stream", [False, True], ids=["whole", "stream"])
@pytest.mark.parametrize("framework", [_with_langchain, _with_llamaindex, _with_pydantic_ai],
                         ids=["langchain", "llamaindex", "pydantic-ai"])
def test_a_framework_sends_reasoning_back_by_its_id(framework, stream, run):
    """And the application keeps only the newest messages."""
    def think(api, n):
        return [api.keep({"type": "reasoning", "summary": [{"type": "summary_text", "text": "Hm."}]},
                         f"{n[0]} is the user, {n[1]} the boss."), api.keep(_says(f"Ok, {n[1]}."))]
    api = ItemsById(lambda api, n: [api.keep(_says(f"Hello {n[0]}."))], think,
                    lambda api, n: [api.keep(_says(" ".join(sorted(n, key=lambda x: int(x[7:-1])))))])
    ward, talk = Ward(), []
    ask = framework(ward, api, stream)
    with _runs(ward, run):
        ask(talk, f"I am {BOB}")
        ask(talk, f"My boss is {ALICE}")
        del talk[:2]
        answer = ask(talk, f"Write to {CAROL}")
    assert [i.get("type") for i in api.sent[-1]["input"]].count("reasoning") == 1
    assert answer == f"{'<EMAIL_1>' if run == 'no run' else BOB} {ALICE} {CAROL}"
    assert not any(v in json.dumps(api.sent) for v in RAW)


def test_the_text_of_a_summary_is_no_json():
    """The answer can be in JSON, but the text of a summary (or of a thinking
    block) is signed: only what the application gets back exactly is restored."""
    from taintward.sdk.placeholders import PlaceholderMap, _strings
    pmap = PlaceholderMap()
    pmap.placeholder_for('Jo "J" Fox', "PERSON")
    text = "Ask PERSON_1. That is <PERSON_1>."
    for block, field in (({"type": "compaction", "content": text}, "content"),
                         ({"type": "thinking", "thinking": text}, "thinking")):
        assert pmap.restore(block)[field] == 'Ask PERSON_1. That is Jo "J" Fox.'
        assert (text, "thinking") in _strings(block, True)
        pmap.restore_inplace(block, json_content=True)
        assert block[field] == 'Ask PERSON_1. That is Jo "J" Fox.'
