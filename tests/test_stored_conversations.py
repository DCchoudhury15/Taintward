"""Conversations that the provider keeps.

A later request holds only the new messages and the id of the answer that it
goes on from: Anthropic's message threads (the SDK's tool runner uses one by
default), and ``previous_response_id`` or ``conversation`` in OpenAI's
Responses API. The model still sees the placeholders of the earlier messages,
so they have to keep their meaning, and no new value may get one of them.

The fake APIs here keep the conversations and apply the documented rules."""

from __future__ import annotations

import asyncio
import contextlib
import functools
import json
import operator
import os
import re

import pytest

from taintward.sdk.integrations import Ward

anthropic = pytest.importorskip("anthropic")
openai = pytest.importorskip("openai")

os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")
os.environ.setdefault("CREWAI_TRACING_ENABLED", "false")
os.environ.setdefault("PYDANTIC_AI_NO_BANNER", "1")

from tests.test_thinking_history import (  # noqa: E402
    FLOWS,
    RAW,
    TALKS,
    TOOLS,
    Api,
    T,
    U,
    X,
    hx,
    user,
)
from tests.wire import another_process, pydantic_ai_openai  # noqa: E402

BOB, ALICE, CAROL = "bob@example.com", "alice@example.com", "carol@example.com"
LINE = "Copy each placeholder exactly"


def _runs(ward, how):
    return ward.run("test") if how == "run" else contextlib.nullcontext()


# --- Anthropic: message threads -----------------------------------------------


class ThreadApi(Api):
    """A Messages API that also keeps conversations. ``bodies``: each request
    as the model sees it, with all earlier messages."""

    def __init__(self, *answers: list, lost: tuple = ()):
        super().__init__(*answers)
        self.sent: list[dict] = []
        self.kept: dict[str, dict] = {}
        self.lost = lost  # the numbers of the requests that find their thread gone

    def answer(self, body: dict) -> tuple[int, dict]:
        self.sent.append(body)
        thread = body.get("thread") or {}
        if thread.get("type") == "continue":
            if "system" in body or "tools" in body:
                return self._refuse("`system` and `tools` are only for a request that creates a thread")
            kept = self.kept.pop(thread["previous_message_id"], None)
            if kept is None or len(self.sent) in self.lost:
                return 404, {"type": "error", "error": {
                    "type": "not_found_error", "message": "The thread was not found",
                    "details": {"error_code": "thread_not_found"}}}
            body = {**kept, "messages": kept["messages"] + body["messages"]}
        status, answer = super().answer(body)
        if status == 200:
            answer["id"] = f"msg_{len(self.sent)}"
            if thread:
                self.kept[answer["id"]] = {
                    **{k: body[k] for k in ("system", "tools") if k in body},
                    "messages": [*body["messages"], {"role": "assistant", "content": answer["content"]}]}
        return status, answer


def _client(ward, api, cls=None):
    transport = hx.MockTransport(api)
    http = hx.AsyncClient(transport=transport) if cls else hx.Client(transport=transport)
    return ward.protect_anthropic((cls or anthropic.Anthropic)(
        api_key="t", base_url="http://fake.local", max_retries=0, http_client=http))


needs_threads = pytest.mark.skipif(
    not hasattr(anthropic.Anthropic(api_key="t").beta.messages, "thread"),
    reason="this anthropic version has no message threads")
REQUEST = {"model": "claude-test", "max_tokens": 9, "system": "You help.", "tools": TOOLS}


def _send(client, turns):
    thread = client.beta.messages.thread(**REQUEST)
    return [thread.send(turn) for turn in turns]


def _stream(client, turns):
    thread = client.beta.messages.thread(**REQUEST)
    out = []
    for turn in turns:
        with thread.stream(turn) as s:
            out.append(s.get_final_message())
    return out


def _create(client, turns):
    """An application that sends ``thread`` itself, and keeps its own copy."""
    out: list = []
    history: list = []
    for turn in turns:
        new = {k: v for k, v in REQUEST.items() if k not in ("system", "tools")}
        history.append(turn)
        try:
            thread = {"type": "continue", "previous_message_id": out[-1].id} if out else None
            r = client.beta.messages.create(**new, messages=[turn], thread=thread) if out else None
        except anthropic.NotFoundError:
            r = None
        if r is None:
            r = client.beta.messages.create(**REQUEST, messages=history, thread={"type": "create"})
        out.append(r)
        history.append({"role": "assistant", "content": [b.model_dump(exclude_none=True) for b in r.content]})
    return out


THREADS = {"send": _send, "stream": _stream, "create": _create}


@needs_threads
@pytest.mark.parametrize("lost", [(), (2,), (3,), (2, 5)], ids=["kept", "lost 1", "lost 2", "lost twice"])
@pytest.mark.parametrize("run", ["run", "no run"])
@pytest.mark.parametrize("how", THREADS)
@pytest.mark.parametrize("name", FLOWS)
def test_threads(name, how, run, lost):
    """Also when the thread is gone and all messages are sent again: they
    have to be the same as before, or the thinking blocks are refused."""
    first, answers, more = FLOWS[name]
    api, ward = ThreadApi(*answers, lost=lost), Ward()
    with _runs(ward, run):
        got = THREADS[how](_client(ward, api), [user(first), *more])
    api.check(len(answers))
    assert not any(v in json.dumps(api.sent) for v in RAW)
    for r in got:
        assert "EMAIL_1" not in str([b for b in r.content if b.type != "thinking"])
    seen = json.dumps(api.bodies[-1])
    assert seen.count(LINE) == ("<" in seen and "_1>" in seen)  # once, if there is a placeholder


@needs_threads
@pytest.mark.parametrize("run", ["run", "no run"])
@pytest.mark.parametrize("stream", [False, True], ids=["create", "stream"])
@pytest.mark.parametrize("ask", [f"Look up {BOB}.", "Look up customer 42."])
def test_tool_runner(ask, stream, run):
    """It sends only the results of the tools after the first request."""
    asked = []

    @anthropic.beta_tool
    def lookup(q: str) -> str:
        """Look something up.

        Args:
            q: what
        """
        asked.append(q)
        return f"{len(asked)}: {[ALICE, CAROL][len(asked) - 1]}"

    bob = BOB in ask
    old, new = ("<EMAIL_1>", "<EMAIL_2>") if bob else ("42", "<EMAIL_1>")
    last = "<EMAIL_3>" if bob else "<EMAIL_2>"
    api = ThreadApi([T(), U("t1", q=old)], [T(), U("t2", q=new)], [T(), X(f"{old}, {new}, {last}")])
    ward = Ward()
    client = _client(ward, api)
    with _runs(ward, run):
        runner = client.beta.messages.tool_runner(
            model="claude-test", max_tokens=9, tools=[lookup], stream=stream, messages=[user(ask)])
        final = runner.until_done()
    api.check(3)
    assert [("thread" in b, b["thread"]["type"]) for b in api.sent] == [
        (True, "create"), (True, "continue"), (True, "continue")]
    first = BOB if bob else "42"
    assert asked == [first, ALICE]
    assert final.content[-1].text == f"{first}, {ALICE}, {CAROL}"
    assert json.dumps(api.bodies[-1]).count(LINE) == 1
    assert not any(v in json.dumps(api.sent) for v in (BOB, ALICE, CAROL))


@needs_threads
def test_async_thread():
    first, answers, more = FLOWS["more values come later"]
    api, ward = ThreadApi(*answers, lost=(3,)), Ward()
    client = _client(ward, api, anthropic.AsyncAnthropic)

    async def talk():
        thread = client.beta.messages.thread(**REQUEST)
        return [await thread.send(turn) for turn in [user(first), *more]]

    got = asyncio.run(talk())
    api.check(3)
    assert got[2].content[-1].text == f"Yes, {RAW[1]}."


@pytest.mark.parametrize("process", ["one process", "another process each time"])
@pytest.mark.parametrize("how", ["conversation", "answer"])
def test_a_conversation_over_several_runs(how, process, monkeypatch):
    """Each run has its own values and there is no vault, so old placeholders
    stay in the answers. Each new value has to get a name that is not in use:
    the id of a conversation is the same in all runs."""
    people = [f"{n}@example.com" for n in ("bob", "alice", "carol", "dave")]
    api = Responses(*[lambda s: " ".join(re.findall(r"<EMAIL_\d+>", json.dumps(
        [i for i in s["input"] if i["role"] == "user"])))] * 4)
    ward = Ward()
    client, id_ = _openai(ward, api), None
    for n, who in enumerate(people):
        with ward.run("turn"):
            r = client.responses.create(model="m", input=f"Mail {who}", **(
                {"conversation": "conv_1"} if how == "conversation" else {"previous_response_id": id_} if id_ else {}))
        id_ = r.id
        *earlier, last = r.output_text.split()
        assert last == who and len(set(earlier)) == n
        assert not any("@" in name for name in earlier)
        if process != "one process":
            another_process(monkeypatch)
        elif n == 2:  # they are numbered on
            first, second = (int(name[7:-1]) for name in earlier)
            assert second == first + 1 and (first == 1 or how == "conversation")


@needs_threads
@pytest.mark.parametrize("between", [False, True], ids=["", "a question without a value"])
@pytest.mark.parametrize("run", ["run", "no run"])
def test_a_thread_of_another_process(run, between):
    """Its placeholders are not known here. A new value must not get the name
    of one of them, and the request still takes no ``system``."""
    api, ward = ThreadApi([X("ok")], [X("ok")]), Ward()
    api.kept["msg_0"] = {"system": "You help.", "messages": [
        user("I am <EMAIL_1>, my friend is <EMAIL_2>."), {"role": "assistant", "content": [X("Hi <EMAIL_1>")]}]}
    client = _client(ward, api)
    with _runs(ward, run):
        id_ = "msg_0"
        if between:
            id_ = client.beta.messages.create(model="claude-test", max_tokens=9, messages=[user("Hi")], thread={
                "type": "continue", "previous_message_id": id_}).id
            api.sent.clear()
        r = client.beta.messages.create(model="claude-test", max_tokens=9, messages=[user(f"Mail {ALICE}")],
                                        thread={"type": "continue", "previous_message_id": id_})
        new = re.findall(r"Mail (<EMAIL_\d+>)", json.dumps(api.sent[0]))
        assert len(new) == 1 and new[0] not in ("<EMAIL_1>", "<EMAIL_2>")
        assert LINE in json.dumps(api.sent[0]["messages"])
        api.answers = [[X(f"<EMAIL_1> wrote to {new[0]}")]]
        r = client.beta.messages.create(model="claude-test", max_tokens=9, messages=[user("Who wrote?")],
                                        thread={"type": "continue", "previous_message_id": r.id})
    assert r.content[0].text == f"<EMAIL_1> wrote to {ALICE}"
    assert LINE not in json.dumps(api.sent[1])
    assert api.errors == []


# --- OpenAI: the Responses API ------------------------------------------------


class Responses:
    """A Responses API that keeps answers and conversations. ``seen``: what the
    model gets. An answer can be a function of that."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.sent: list[dict] = []
        self.seen: list[dict] = []
        self.kept: dict[str, list] = {}

    def __call__(self, request):
        body = json.loads(request.content)
        self.sent.append(body)
        conversation = body.get("conversation")
        if isinstance(conversation, dict):
            conversation = conversation["id"]
        after = body.get("previous_response_id") or conversation
        new = body["input"]
        items = self.kept.get(after, []) + (new if isinstance(new, list) else [{"role": "user", "content": new}])
        # The instructions of an earlier request do not count any more.
        self.seen.append({"instructions": body.get("instructions"), "input": items})
        text = self.answers.pop(0)
        if callable(text):
            text = text(self.seen[-1])
        output = [{"id": "o", "type": "message", "role": "assistant", "status": "completed",
                   "content": [{"type": "output_text", "text": text, "annotations": []}]}]
        id_ = f"resp_{len(self.sent)}"
        if body.get("store", True):
            self.kept[id_] = items + output
        if conversation:
            self.kept[conversation] = items + output
        answer = {"id": id_, "object": "response", "created_at": 1, "model": "m", "status": "completed",
                  "output": output, "parallel_tool_calls": True, "tool_choice": "auto", "tools": [],
                  "store": body.get("store", True),
                  "conversation": {"id": conversation} if conversation else None,
                  "usage": {"input_tokens": 1, "input_tokens_details": {"cached_tokens": 0}, "output_tokens": 1,
                            "output_tokens_details": {"reasoning_tokens": 0}, "total_tokens": 2}}
        if not body.get("stream"):
            return hx.Response(200, json=answer)
        at = {"item_id": "o", "output_index": 0, "content_index": 0}
        events = [{"type": "response.created", "response": {**answer, "status": "in_progress", "output": []}},
                  *({"type": "response.output_text.delta", "delta": text[k:k + 4], "logprobs": [], **at}
                    for k in range(0, len(text), 4)),
                  {"type": "response.output_text.done", "text": text, "logprobs": [], **at},
                  {"type": "response.completed", "response": answer}]
        return hx.Response(200, headers={"content-type": "text/event-stream"}, content="".join(
            f"event: {e['type']}\ndata: {json.dumps({**e, 'sequence_number': n})}\n\n"
            for n, e in enumerate(events)).encode())


def _openai(ward, api, cls=None):
    transport = hx.MockTransport(api)
    http = hx.AsyncClient(transport=transport) if cls else hx.Client(transport=transport)
    return ward.protect_openai((cls or openai.OpenAI)(
        api_key="t", base_url="http://fake.local/v1", max_retries=0, http_client=http))


def _ask(client, stream=False, **request):
    r = client.responses.create(model="m", stream=stream, **request)
    if not stream:
        return r.id, r.output_text
    text, id_ = "", None
    for event in r:
        if event.type == "response.output_text.delta":
            text += event.delta
        elif event.type == "response.completed":
            id_ = event.response.id
            assert event.response.output_text == text
    return id_, text


@pytest.mark.parametrize("run", ["run", "no run"])
@pytest.mark.parametrize("stream", [False, True], ids=["create", "stream"])
@pytest.mark.parametrize("by", ["previous_response_id", "conversation", "conversation object"])
def test_responses(by, stream, run):
    def mails(seen):  # the names that the model got, in order
        return list(dict.fromkeys(re.findall(r"<EMAIL_\d+>", json.dumps(seen["input"]))))

    api = Responses(lambda s: f"Hello {mails(s)[0]}", lambda s: f"{mails(s)[0]} to {mails(s)[1]}",
                    lambda s: f"It is {mails(s)[0]}, not {mails(s)[1]}.")
    ward = Ward()
    client = _openai(ward, api)
    after = {} if by == "previous_response_id" else {
        "conversation": "conv_1" if by == "conversation" else {"id": "conv_1"}}
    with _runs(ward, run):
        got = []
        for text in (f"I am {BOB}", f"Write to {ALICE}", "What is my mail?"):
            id_, answer = _ask(client, stream, input=text, instructions="You help.", **after)
            got.append(answer)
            if by == "previous_response_id":
                after = {"previous_response_id": id_}
    assert got == [f"Hello {BOB}", f"{BOB} to {ALICE}", f"It is {BOB}, not {ALICE}."]
    assert not any(v in json.dumps(api.sent) for v in (BOB, ALICE))
    assert len(mails(api.seen[-1])) == 2
    for seen in api.seen:  # the model gets the line with every request
        assert seen["instructions"].startswith("You help.") and seen["instructions"].count(LINE) == 1
        assert mails(seen)[0] in seen["instructions"]


def test_two_answers_to_one_question():
    """An application can go on from the same answer twice."""
    api = Responses("Hello <EMAIL_1>", "<EMAIL_1> and <EMAIL_2>", "<EMAIL_1> and <EMAIL_3>")
    client = _openai(Ward(), api)
    id_, _ = _ask(client, input=f"I am {BOB}")
    assert _ask(client, input=ALICE, previous_response_id=id_)[1] == f"{BOB} and {ALICE}"
    assert _ask(client, input=CAROL, previous_response_id=id_)[1] == f"{BOB} and {CAROL}"


@pytest.mark.parametrize("between", [False, True], ids=["", "a question without a value"])
@pytest.mark.parametrize("why", ["another process", "the run has ended", "not stored"])
def test_an_answer_whose_values_are_not_known_any_more(why, between):
    """A new value must not get the name of an older one: the answer would
    hold the data of another person."""
    api = Responses("Hello <EMAIL_1>", *["Fine."] * between, lambda s: "<EMAIL_1> and " + re.findall(
        r"<EMAIL_\d+>", s["input"][-1]["content"])[0])
    ward = Ward()
    client = _openai(ward, api)
    with _runs(ward, "run" if why == "the run has ended" else "no run"):
        id_, _ = _ask(client, input=f"I am {BOB}", store=why != "not stored")
    if why == "another process":
        id_ = "resp_elsewhere"
    with _runs(ward, "run" if why == "the run has ended" else "no run"):
        if between:
            id_, _ = _ask(client, input="How are you?", previous_response_id=id_)
        _, answer = _ask(client, input=f"Mail {ALICE}", previous_response_id=id_)
    assert answer == f"<EMAIL_1> and {ALICE}"


def test_a_vault_keeps_the_values_for_later_runs():
    from taintward.sdk.vault import MemoryVault

    api = Responses("Hello <EMAIL_1>", "<EMAIL_1> and <EMAIL_2>")
    ward = Ward(placeholder_vault=MemoryVault())
    client = _openai(ward, api)
    with ward.run("one", conversation_id="c1"):
        id_, _ = _ask(client, input=f"I am {BOB}")
    with ward.run("two", conversation_id="c1"):
        assert _ask(client, input=ALICE, previous_response_id=id_)[1] == f"{BOB} and {ALICE}"


@pytest.mark.parametrize("how", TALKS)
def test_a_question_without_a_value_in_a_later_run(how):
    """The model still knows the placeholder of an earlier run, and only the
    vault knows whose it is. (Each of these checks what the application gets.)"""
    from taintward.sdk.vault import MemoryVault

    api = Api([X("Hello <EMAIL_1>")], [X("I write to <EMAIL_1>."), U("t1", to="<EMAIL_1>")])
    ward = Ward(placeholder_vault=MemoryVault())
    for question in (f"I am {RAW[0]}", "Write to me."):
        with ward.run("turn", conversation_id="c1"):
            TALKS[how](ward, api, question, [], 1)
    api.check(2)


@pytest.mark.parametrize("how", TALKS)
def test_a_value_of_an_earlier_run_that_nothing_shows(how):
    """Its key gave it away in a message that is not there any more."""
    from taintward.sdk.vault import MemoryVault

    api = Api([X("ok")], [X("It is <SSN_1>.")])
    ward = Ward(placeholder_vault=MemoryVault())
    for question in ('{"ssn": "234121999"}', "Is it 234121999?"):
        with ward.run("turn", conversation_id="c1"):
            TALKS[how](ward, api, question, [], 1)
    api.check(2)
    assert "234121999" not in json.dumps(api.bodies)


def test_a_tool_gets_the_values_of_an_earlier_run():
    from taintward.sdk.vault import MemoryVault

    got = []
    pytest.importorskip("langchain_core")
    from langchain_core.tools import tool

    @tool
    def send(to: str) -> str:
        """Send a mail."""
        got.append(to)
        return "ok"

    ward = Ward({"send": "internal"}, placeholder_vault=MemoryVault())
    send, = ward.wrap_langchain_tools([send])
    with ward.run("one", conversation_id="c1"):
        name = ward.llm_placeholder_map().placeholder_for(BOB, "EMAIL_ADDRESS")
    with ward.run("two", conversation_id="c1"):
        send.invoke({"to": name})
    with ward.run("other", conversation_id="c2"):
        send.invoke({"to": name})
    assert "@" in got[0] and name not in got[0]  # a token of the address
    assert got[1] == name


def test_a_question_that_is_one_text(monkeypatch):
    """Claude behind a Responses API: the line for the model stands behind the
    first message with a placeholder. Here that message is a text."""
    api, ward = Responses("Hello", "Hello <EMAIL_1>"), Ward()
    client = _openai(ward, api)
    first = client.responses.create(model="claude-test", input="Hello")
    r = client.responses.create(model="claude-test", input=f"I am {BOB}", previous_response_id=first.id)
    assert r.output_text == f"Hello {BOB}"
    question, note = api.sent[1]["input"]
    assert question == {"role": "user", "content": "I am <EMAIL_1>"}
    assert note["role"] == "user" and LINE in note["content"]


def test_responses_async():
    api = Responses("Hello <EMAIL_1>", "<EMAIL_1> and <EMAIL_2>")
    client = _openai(Ward(), api, openai.AsyncOpenAI)

    async def talk():
        r = await client.responses.create(model="m", input=f"I am {BOB}")
        r = await client.responses.create(model="m", input=ALICE, previous_response_id=r.id)
        return r.output_text

    assert asyncio.run(talk()) == f"{BOB} and {ALICE}"


class Stored(Responses):
    """The other calls for what OpenAI keeps: conversations and their items
    (two on a page), and answers that are asked for later."""

    def __init__(self, *answers):
        super().__init__(*answers)
        self.later: dict[str, dict] = {}  # finished answers
        self.metadata: dict[str, dict] = {}
        self.raw: list[str] = []

    def __call__(self, request):
        path, body = request.url.path.removeprefix("/v1/").split("/"), json.loads(request.content or b"{}")
        self.raw.append(request.content.decode())
        query = request.url.params
        if path[0] == "conversations":
            return hx.Response(200, json=self._conversation(request.method, path[1:], body, query))
        if path == ["responses"]:
            return self._respond(request, body)
        id_, *more = path[1:]
        if more == ["input_items"]:
            return hx.Response(200, json=self._page(self._items(self.kept[id_][:-1]), query))
        answer = self.later[id_] if not more else {**self.later[id_], "status": "cancelled"}
        return _events(answer) if query.get("stream") == "true" else hx.Response(200, json=answer)

    def _respond(self, request, body):
        whole = {**body, "stream": False}
        answer = super().__call__(hx.Request("POST", request.url, json=whole)).json()
        answer["text"] = body.get("text") or {"format": {"type": "text"}}
        self.later[answer["id"]] = answer
        if body.get("background"):
            answer = {**answer, "status": "queued", "output": []}
        return _events(answer) if body.get("stream") else hx.Response(200, json=answer)

    def _conversation(self, method, path, body, query):
        if not path:
            path = [f"conv_{len(self.kept) + 1}"]
            self.kept[path[0]] = list(body.get("items") or [])
        id_, *more = path
        if not more:
            self.metadata[id_] = body.get("metadata") or self.metadata.get(id_, {})
            return {"id": id_, "object": "conversation", "created_at": 1, "metadata": self.metadata[id_]}
        if method == "POST":
            self.kept[id_] = self.kept.get(id_, []) + body["items"]
            return self._page(self._items(body["items"]), {})
        if method == "DELETE":
            return self._conversation(method, [id_], {}, query)
        items = self._items(self.kept[id_])
        return self._page(items, query) if more == ["items"] else next(i for i in items if i["id"] == more[1])

    @staticmethod
    def _items(items):
        return [{"id": f"item_{n}", "type": "message", "status": "completed", "role": i["role"], "content": [
            {"type": "input_text", "text": i["content"]}] if isinstance(i["content"], str) else i["content"]}
            for n, i in enumerate(items)]

    @staticmethod
    def _page(items, query):
        start = next((n for n, i in enumerate(items, 1) if i["id"] == query.get("after")), 0)
        page = items[start:start + 2]
        return {"object": "list", "data": page, "has_more": start + 2 < len(items),
                "first_id": page[0]["id"] if page else None, "last_id": page[-1]["id"] if page else None}


def _events(answer):
    events = [{"type": "response.created", "response": {**answer, "status": "in_progress", "output": []}}]
    for n, item in enumerate(answer["output"]):
        at = {"item_id": item["id"], "output_index": n, "content_index": 0}
        text = item["content"][0]["text"]
        events += [{"type": "response.output_item.added", "output_index": n,
                    "item": {**item, "status": "in_progress", "content": []}},
                   {"type": "response.content_part.added", "part": {**item["content"][0], "text": ""}, **at},
                   *({"type": "response.output_text.delta", "delta": text[k:k + 4], "logprobs": [], **at}
                     for k in range(0, len(text), 4)),
                   {"type": "response.output_text.done", "text": text, "logprobs": [], **at},
                   {"type": "response.content_part.done", "part": item["content"][0], **at},
                   {"type": "response.output_item.done", "output_index": n, "item": item}]
    events.append({"type": "response.completed", "response": answer})
    return hx.Response(200, headers={"content-type": "text/event-stream"}, content="".join(
        f"event: {e['type']}\ndata: {json.dumps({**e, 'sequence_number': n})}\n\n"
        for n, e in enumerate(events)).encode())


def _mails(seen):  # the names that the model got, in order
    return list(dict.fromkeys(re.findall(r"<EMAIL_\d+>", json.dumps(seen["input"]))))


def _done(value):
    """The result of a call, also of the async client."""
    if not hasattr(value, "__await__"):
        return value

    async def wait():
        return await value
    return asyncio.run(wait())


def _all(pages):
    """All items of a list, also behind the first page."""
    async def read():
        return [item async for item in pages]
    return asyncio.run(read()) if hasattr(pages, "__aiter__") else list(pages)


CLIENTS = pytest.mark.parametrize("cls", [None, openai.AsyncOpenAI], ids=["sync", "async"])


@CLIENTS
@pytest.mark.parametrize("run", ["run", "no run"])
def test_a_conversation_that_the_application_fills(run, cls):
    api = Stored(lambda s: "{0} wrote to {1} and {2}".format(*_mails(s)))
    ward = Ward()
    client = _openai(ward, api, cls)
    with _runs(ward, run):
        c = _done(client.conversations.create(items=[user(f"I am {BOB}")], metadata={"mail": BOB}))
        assert c.metadata == {"mail": BOB}
        assert _done(client.conversations.update(c.id, metadata={"boss": ALICE})).metadata == {"boss": ALICE}
        assert _done(client.conversations.retrieve(c.id)).metadata == {"boss": ALICE}
        added = _done(client.conversations.items.create(c.id, items=[
            {"role": "assistant", "content": "Hi"}, user(f"My boss is {ALICE}")]))
        assert [i.content[0].text for i in added.data] == ["Hi", f"My boss is {ALICE}"]
        r = _done(client.responses.create(model="m", input=f"And {CAROL}?", conversation=c.id))
    assert r.output_text == f"{BOB} wrote to {ALICE} and {CAROL}"
    assert not any(v in raw for v in (BOB, ALICE, CAROL) for raw in api.raw)
    assert "<EMAIL_1>" in api.seen[0]["instructions"]  # the line for the model
    assert LINE not in json.dumps(api.seen[0]["input"])  # and nothing about it in what is kept


@CLIENTS
@pytest.mark.parametrize("run", ["run", "no run"])
def test_what_is_kept_can_be_read_again(run, cls):
    api = Stored("Hello <EMAIL_1>", "<EMAIL_1> to <EMAIL_2>")
    ward = Ward()
    client = _openai(ward, api, cls)
    with _runs(ward, run):
        id_ = _done(client.conversations.create()).id
        r = _done(client.responses.create(model="m", input=f"I am {BOB}", conversation=id_))
        r = _done(client.responses.create(model="m", input=f"Write to {ALICE}", conversation={"id": id_}))
        items = _all(client.conversations.items.list(id_, limit=2))
        assert [i.content[0].text for i in items] == [
            f"I am {BOB}", f"Hello {BOB}", f"Write to {ALICE}", f"{BOB} to {ALICE}"]
        page = _done(client.conversations.items.list(conversation_id=id_))
        assert [i.content[0].text for i in page.data] == [f"I am {BOB}", f"Hello {BOB}"]
        assert _done(page.get_next_page()).data[1].content[0].text == f"{BOB} to {ALICE}"
        item = _done(client.conversations.items.retrieve("item_2", conversation_id=id_))
        assert item.content[0].text == f"Write to {ALICE}"
        _done(client.conversations.update(id_, metadata={"mail": BOB}))
        gone = _done(client.conversations.items.delete("item_3", conversation_id=id_))
        assert gone.metadata == {"mail": BOB}  # the answer is the conversation
        asked = _all(client.responses.input_items.list(r.id))
        assert [i.content[0].text for i in asked] == [f"I am {BOB}", f"Hello {BOB}", f"Write to {ALICE}"]


@CLIENTS
@pytest.mark.parametrize("how", ["whole", "stream", "stream helper", "raw", "cancel"])
@pytest.mark.parametrize("run", ["run", "no run"])
def test_an_answer_that_is_asked_for_later(run, how, cls):
    """``background=True``: the first call comes back without a text."""
    name = 'Bob "B" Brown'
    api = Stored('{"to": "<EMAIL_1>", "note": "<EMAIL_1> is <PERSON_1>"}')
    ward = Ward()
    client = _openai(ward, api, cls)
    form = {"format": {"type": "json_object"}}

    async def aread(events):
        return [e async for e in events]

    with _runs(ward, run):
        pmap = ward.llm_placeholder_map()
        r = _done(client.responses.create(model="m", input=f"I am {BOB}", background=True, text=form))
        assert r.status == "queued" and r.output == []
        if run == "run":  # a value that needs escapes in JSON
            pmap.placeholder_for(name, "PERSON")
        if how == "whole":
            text = _done(client.responses.retrieve(r.id)).output_text
        elif how == "cancel":
            text = _done(client.responses.cancel(r.id)).output_text
        elif how == "raw":
            text = _done(client.responses.with_raw_response.retrieve(r.id)).parse().output_text
        elif how == "stream":
            events = _done(client.responses.retrieve(response_id=r.id, stream=True))
            events = asyncio.run(aread(events)) if cls else list(events)
            text = "".join(e.delta for e in events if e.type == "response.output_text.delta")
            assert events[-1].response.output_text == text
        elif cls:
            async def talk():
                async with client.responses.stream(response_id=r.id) as stream:
                    return (await stream.get_final_response()).output_text
            text = asyncio.run(talk())
        else:
            with client.responses.stream(response_id=r.id) as stream:
                text = stream.get_final_response().output_text
    assert json.loads(text) == {"to": BOB, "note": f"{BOB} is {name if run == 'run' else '<PERSON_1>'}"}


def test_reading_what_nobody_here_knows():
    """The placeholders stay, and a new item takes no name that is in use."""
    api = Stored(lambda s: " ".join(_mails(s)))
    client = _openai(Ward(), api)
    api.kept["conv_7"] = [user("I am <EMAIL_1>"), {"role": "assistant", "content": "Hello <EMAIL_1>"}]
    api.later["resp_7"] = {"id": "resp_7", "object": "response", "created_at": 1, "model": "m",
                           "status": "completed", "parallel_tool_calls": True, "tool_choice": "auto", "tools": [],
                           "output": [{"id": "o", "type": "message", "role": "assistant", "status": "completed",
                                       "content": [{"type": "output_text", "text": "I am <EMAIL_1>", "annotations": []}]}]}
    assert client.responses.retrieve("resp_7").output_text == "I am <EMAIL_1>"
    assert [i.content[0].text for i in client.conversations.items.list("conv_7")] == ["I am <EMAIL_1>", "Hello <EMAIL_1>"]
    added = client.conversations.items.create("conv_7", items=[user(f"My boss is {ALICE}")])
    assert added.data[0].content[0].text == f"My boss is {ALICE}"
    r = client.responses.create(model="m", input=f"And {CAROL}?", conversation="conv_7")
    assert r.output_text == f"<EMAIL_1> {ALICE} {CAROL}"


@pytest.mark.parametrize("vault", [True, False])
def test_reading_in_a_later_run(vault):
    from taintward.sdk.vault import MemoryVault

    api = Stored("Hello <EMAIL_1>")
    ward = Ward(placeholder_vault=MemoryVault() if vault else None)
    client = _openai(ward, api)
    with ward.run("one", conversation_id="c1" if vault else None):
        id_ = client.conversations.create().id
        r = client.responses.create(model="m", input=f"I am {BOB}", conversation=id_)
    with ward.run("two", conversation_id="c1" if vault else None):
        name = BOB if vault else "<EMAIL_1>"
        assert client.responses.retrieve(r.id).output_text == f"Hello {name}"
        assert [i.content[0].text for i in client.conversations.items.list(id_)] == [f"I am {name}", f"Hello {name}"]


def _over_httpx(api):
    """The libraries below can need httpx where the SDK in the other tests has httpx2."""
    import httpx

    def answer(request):
        r = api(request)
        return httpx.Response(200, headers={"content-type": r.headers["content-type"]}, content=r.content)
    return httpx.MockTransport(answer)


@pytest.mark.parametrize("how", ["create", "stream", "async", "async stream"])
def test_litellm(how, monkeypatch):
    litellm = pytest.importorskip("litellm")
    import httpx
    from litellm.llms.custom_httpx.http_handler import AsyncHTTPHandler, HTTPHandler

    from taintward.sdk.integrations.litellm import protect_litellm

    def ask(**request):
        request = dict(model="openai/m", api_key="t", api_base="http://fake.local/v1", num_retries=0,
                       stream="stream" in how, **request)
        if "async" in how:
            return asyncio.run(aask(request))
        http = HTTPHandler()
        http.client = httpx.Client(transport=_over_httpx(api))
        return read(litellm.responses(client=http, **request))

    async def aask(request):
        http = AsyncHTTPHandler()
        http.client = httpx.AsyncClient(transport=_over_httpx(api))
        r = await litellm.aresponses(client=http, **request)
        return read([event async for event in r] if request["stream"] else r)

    def read(r):
        if "stream" not in how:
            return r.id, r.output[0].content[0].text
        events = list(r)
        return next(e.response.id for e in events if e.type == "response.completed"), "".join(
            e.delta for e in events if e.type == "response.output_text.delta")

    for name in ("completion", "acompletion", "responses", "aresponses", "text_completion", "atext_completion"):
        monkeypatch.setattr(litellm, name, getattr(litellm, name))  # undone after the test
    protect_litellm(ward=Ward())
    api = Responses("Hello <EMAIL_1>", "<EMAIL_1> to <EMAIL_2>")
    id_, text = ask(input=f"I am {BOB}")
    assert text == f"Hello {BOB}"
    assert ask(input=f"Write to {ALICE}", previous_response_id=id_)[1] == f"{BOB} to {ALICE}"
    assert [seen["input"][-1]["content"] for seen in api.seen] == ["I am <EMAIL_1>", "Write to <EMAIL_2>"]


# --- The frameworks ----------------------------------------------------------


def _clients(api):
    import httpx
    settings = dict(api_key="t", base_url="http://fake.local/v1", max_retries=0)
    return (openai.OpenAI(http_client=httpx.Client(transport=_over_httpx(api)), **settings),
            openai.AsyncOpenAI(http_client=httpx.AsyncClient(transport=_over_httpx(api)), **settings))


def _langchain(ward, api, stream, by):
    """``by``: how the application goes on from the last answer. "auto": the
    framework takes its id from the messages, and leaves out the ones before."""
    ChatOpenAI = pytest.importorskip("langchain_openai").ChatOpenAI
    client, aclient = _clients(api)
    model = ward.protect_langchain_model(ChatOpenAI(
        model="gpt-5.2", api_key="t", use_responses_api=True, use_previous_response_id=by != "id",
        root_client=client, client=client.chat.completions,
        root_async_client=aclient, async_client=aclient.chat.completions))
    talk: list = []

    def ask(question):
        settings = {"previous_response_id": talk[-1].response_metadata["id"]} if by == "id" and talk else {}
        messages = [*{"id": [], "auto": talk, "auto, trimmed": talk[-1:]}[by], ("user", question)]
        if stream:
            chunks = list(model.stream(messages, **settings))
            answer = functools.reduce(operator.add, chunks)
        else:
            answer = model.invoke(messages, **settings)
        talk.extend([("user", question), answer])
        return "".join(b["text"] for b in answer.content)
    return ask


def _llamaindex(ward, api, stream, by):
    OpenAIResponses = pytest.importorskip("llama_index.llms.openai").OpenAIResponses
    from llama_index.core.llms import ChatMessage
    if by != "id":
        pytest.skip("it has only this way")
    client, aclient = _clients(api)
    llm = ward.protect_llamaindex_llm(OpenAIResponses(
        model="gpt-5.2", api_key="t", openai_client=client, async_openai_client=aclient, track_previous_responses=True))

    def ask(question):
        talk = [ChatMessage(role="user", content=question)]
        return (list(llm.stream_chat(talk))[-1] if stream else llm.chat(talk)).message.content
    return ask


def _pydantic_ai(ward, api, stream, by):
    OpenAIResponsesModel = pydantic_ai_openai().OpenAIResponsesModel
    from pydantic_ai import Agent
    from pydantic_ai.providers.openai import OpenAIProvider

    if by == "auto, trimmed":
        pytest.skip("it sends the messages again when earlier ones are missing")
    provider = OpenAIProvider(openai_client=_clients(api)[1])
    agent = Agent(ward.protect_pydantic_ai_model(OpenAIResponsesModel("gpt-5.2", provider=provider)))
    talk: list = []

    async def aask(question):
        settings = {} if by == "id" and not talk else {
            "openai_previous_response_id": talk[-1].provider_response_id if by == "id" else "auto"}
        request = dict(message_history={"id": [], "auto": talk, "auto, trimmed": talk[-2:]}[by], model_settings=settings)
        if stream:
            async with agent.run_stream(question, **request) as r:
                output = await r.get_output()
        else:
            r = await agent.run(question, **request)
            output = r.output
        talk[:] = r.all_messages()
        return output
    return lambda question: asyncio.run(aask(question))


def _crewai(ward, api, stream, by):
    LLM = pytest.importorskip("crewai").LLM
    if by != "id":
        pytest.skip("it has only this way")
    llm = LLM(model="openai/gpt-5.2", api="responses", api_key="t", auto_chain=True, stream=stream)
    llm._client = _clients(api)[0]
    llm = ward.protect_crewai_llm(llm)
    return lambda question: llm.call([{"role": "user", "content": question}])


def _google_adk(ward, api, stream, by):
    """ADK does it with the Interactions API of Gemini, the same way: a request
    with an id sends only what is new. How much of the conversation the model
    object gets depends on ADK's version."""
    pytest.importorskip("google.adk.integrations.openai", exc_type=ImportError)
    from google.adk.integrations.openai import OpenAIResponsesLlm
    from google.adk.models import LlmRequest
    from google.adk.models.interactions_utils import _get_latest_user_contents
    from google.genai import types

    class Model(OpenAIResponsesLlm):
        async def generate_content_async(self, llm_request, stream=False):
            llm_request.contents = _get_latest_user_contents(llm_request.contents)
            async for r in super().generate_content_async(llm_request, stream):
                yield r
    model = ward.protect_adk_model(Model(model="gpt-5.2", client=_clients(api)[1]))
    talk: list = []
    last: list = []

    async def aask(question):
        new = types.Content(role="user", parts=[types.Part(text=question)])
        request = LlmRequest(model="gpt-5.2", contents=[*{"id": [], "auto": talk, "auto, trimmed": talk[-1:]}[by], new])
        request.previous_interaction_id = last[-1] if last else None
        *_, answer = [r async for r in model.generate_content_async(request, stream)]
        talk.extend([new, answer.content])
        last.append(answer.interaction_id)
        return "".join(p.text for p in answer.content.parts)
    return lambda question: asyncio.run(aask(question))


FRAMEWORKS = {"langchain": _langchain, "llamaindex": _llamaindex, "pydantic-ai": _pydantic_ai, "crewai": _crewai,
              "google-adk": _google_adk}
frameworks = pytest.mark.parametrize("framework", FRAMEWORKS)
streams = pytest.mark.parametrize("stream", [False, True], ids=["whole", "stream"])
ways = pytest.mark.parametrize("by", ["id", "auto", "auto, trimmed"])


@frameworks
@streams
@ways
@pytest.mark.parametrize("run", ["run", "no run"])
def test_a_framework_goes_on_from_an_answer(framework, stream, by, run):
    api = Responses("Hello <EMAIL_1>", "<EMAIL_1> to <EMAIL_2>", "It is <EMAIL_1>, not <EMAIL_2>.")
    ward = Ward()
    ask = FRAMEWORKS[framework](ward, api, stream, by)
    with _runs(ward, run):
        got = [ask(question) for question in (f"I am {BOB}", f"Write to {ALICE}", "What is my mail?")]
    assert got == [f"Hello {BOB}", f"{BOB} to {ALICE}", f"It is {BOB}, not {ALICE}."]
    assert not any(v in json.dumps(api.sent) for v in (BOB, ALICE))
    assert [bool(body.get("previous_response_id")) for body in api.sent] == [False, True, True]


@frameworks
@streams
@ways
@pytest.mark.parametrize("vault", [False, True], ids=["", "vault"])
def test_a_framework_goes_on_in_a_later_run(framework, stream, by, vault):
    """Without a vault the values of the first run are gone, but no other
    person gets their names."""
    from taintward.sdk.vault import MemoryVault

    api = Responses("Hello <EMAIL_1>", lambda s: "<EMAIL_1> and " + re.findall(
        r"<EMAIL_\d+>", json.dumps(s["input"][-1]))[-1])
    ward = Ward(placeholder_vault=MemoryVault() if vault else None)
    ask = FRAMEWORKS[framework](ward, api, stream, by)
    with ward.run("one", conversation_id="c1" if vault else None):
        assert ask(f"I am {BOB}") == f"Hello {BOB}"
    with ward.run("two", conversation_id="c1" if vault else None):
        got = ask(f"Mail {ALICE}")
    # The last answer has it, too. With "auto" the application gives that to the
    # framework.
    known = vault or by != "id"
    assert got == f"{BOB if known else '<EMAIL_1>'} and {ALICE}"
