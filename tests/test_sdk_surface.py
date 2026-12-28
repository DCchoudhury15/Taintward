"""Every call of the OpenAI and Anthropic SDKs that takes user content,
checked on the wire.

The test walks a protected client, calls each method once per content
field with a name, an email and an SSN in that field, and records what goes
out over HTTP (a fake transport). A call whose request carries the raw
values leaks. It must then be in NOT_COVERED, with the reason it is left
out. A new SDK release that adds such a call, or a call on the list that
no longer leaks, fails this test: so a new way around the protection
cannot appear unnoticed. CI also runs it each week against the newest SDKs.

The lists may name calls that only some SDK versions have: a listed call
the installed SDK does not have is skipped.
"""

from __future__ import annotations

import importlib
import importlib.util
import inspect

import pytest
from opentelemetry.sdk.trace import TracerProvider

from taintward.sdk.integrations import Ward
from taintward.sdk.integrations.llm_clients import protect_anthropic, protect_openai

EMAIL = "jo.fox@example.com"
SSN = "234-12-1234"
TEXT = f"Please write to Jo Fox at {EMAIL}, my ssn is {SSN}."

# Parameters that carry user content. ("text" is left out: in these APIs it
# holds output format settings.)
CONTENT = ("messages", "input", "prompt", "instructions", "system", "content", "query",
           "suffix", "documents", "requests", "items", "questions", "file", "files")
# Raw HTTP helpers on the client itself send whatever they are given.
RAW_HELPERS = {"post", "put", "patch", "delete", "get", "get_api_list", "request"}
FILE_PARAMS = {"file", "video", "image", "audio_sample", "mask"}

STORED = ("stores data with the provider for later use, so placeholders could not be "
          "restored; keep personal data out or route it through the gateway")
MEDIA = "audio, image and video prompts and files are not redacted"
REALTIME = "realtime sessions run over a WebSocket that Taintward does not see"

# (sdk, call, field) -> why it is not covered.
NOT_COVERED = {
    ("openai", "audio.speech.create", "input"): MEDIA,
    ("openai", "audio.speech.create", "instructions"): MEDIA,
    ("openai", "audio.transcriptions.create", "file"): MEDIA,
    ("openai", "audio.transcriptions.create", "prompt"): MEDIA,
    ("openai", "audio.translations.create", "file"): MEDIA,
    ("openai", "audio.translations.create", "prompt"): MEDIA,
    ("openai", "images.edit", "prompt"): MEDIA,
    ("openai", "images.generate", "prompt"): MEDIA,
    ("openai", "videos.create", "prompt"): MEDIA,
    ("openai", "videos.create_and_poll", "prompt"): MEDIA,
    ("openai", "videos.edit", "prompt"): MEDIA,
    ("openai", "videos.extend", "prompt"): MEDIA,
    ("openai", "videos.remix", "prompt"): MEDIA,
    ("openai", "content_provenance_checks.create", "file"): MEDIA,
    ("openai", "realtime.calls.accept", "instructions"): REALTIME,
    ("openai", "realtime.calls.accept", "prompt"): REALTIME,
    ("openai", "beta.realtime.sessions.create", "instructions"): REALTIME,
    ("openai", "fine_tuning.jobs.create", "suffix"): "a name suffix for the new model, not user content",
    ("openai", "files.create", "file"): "only files with purpose batch are masked; " + STORED,
    ("openai", "beta.agents.create", "instructions"): STORED,
    ("openai", "beta.agents.update", "instructions"): STORED,
    ("openai", "beta.agents.sessions.create", "input"): STORED,
    ("openai", "beta.assistants.create", "instructions"): STORED,
    ("openai", "beta.assistants.update", "instructions"): STORED,
    ("openai", "beta.threads.create", "messages"): STORED,
    ("openai", "beta.threads.create_and_run", "instructions"): STORED,
    ("openai", "beta.threads.create_and_run_poll", "instructions"): STORED,
    ("openai", "beta.threads.create_and_run_stream", "instructions"): STORED,
    ("openai", "beta.threads.messages.create", "content"): STORED,
    ("openai", "beta.threads.runs.create", "instructions"): STORED,
    ("openai", "beta.threads.runs.create_and_poll", "instructions"): STORED,
    ("openai", "beta.threads.runs.create_and_stream", "instructions"): STORED,
    ("openai", "beta.threads.runs.stream", "instructions"): STORED,
    ("openai", "containers.files.create", "file"): STORED,
    ("openai", "skills.create", "files"): STORED,
    ("openai", "skills.versions.create", "files"): STORED,
    ("openai", "vector_stores.file_batches.upload_and_poll", "files"): STORED,
    ("openai", "vector_stores.files.upload", "file"): STORED,
    ("openai", "vector_stores.files.upload_and_poll", "file"): STORED,
    ("openai", "vector_stores.search", "query"): STORED,
    ("openai", "beta.agents.memory_stores.notes.create", "content"): STORED,
    ("openai", "beta.agents.memory_stores.notes.update", "content"): STORED,
    ("anthropic", "beta.agents.create", "system"): STORED,
    ("anthropic", "beta.agents.update", "system"): STORED,
    ("anthropic", "beta.dreams.create", "instructions"): STORED,
    ("anthropic", "beta.files.upload", "file"): STORED,
    ("anthropic", "beta.memory_stores.memories.create", "content"): STORED,
    ("anthropic", "beta.memory_stores.memories.update", "content"): STORED,
    ("anthropic", "beta.organization.plugins.create", "files"): STORED,
    ("anthropic", "beta.organization.plugins.versions.create", "files"): STORED,
    ("anthropic", "organization.plugins.create", "files"): STORED,
    ("anthropic", "organization.plugins.versions.create", "files"): STORED,
    ("anthropic", "beta.organization.claude_tag.bundles.create", "instructions"): STORED,
    ("anthropic", "beta.organization.claude_tag.bundles.update", "instructions"): STORED,
    ("anthropic", "beta.skills.create", "files"): STORED,
    ("anthropic", "beta.skills.versions.create", "files"): STORED,
    ("anthropic", "files.upload", "file"): STORED,
    ("anthropic", "skills.create", "files"): STORED,
    ("anthropic", "skills.versions.create", "files"): STORED,
}

# Calls of retired APIs warn when used; that is not what this test checks.
pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")

needs = {sdk: pytest.mark.skipif(importlib.util.find_spec(sdk) is None, reason=f"{sdk} not installed")
         for sdk in ("openai", "anthropic")}


def _value(name: str):
    if name == "messages":
        return [{"role": "user", "content": TEXT}]
    if name == "items":
        return [{"type": "message", "role": "user", "content": TEXT}]
    if name == "questions":
        return [{"type": "predicate", "instructions": TEXT}]
    if name == "requests":
        return [{"custom_id": "a", "params": {"model": "m", "max_tokens": 1,
                                              "messages": [{"role": "user", "content": TEXT}]}}]
    if name == "file":
        return ("note.txt", TEXT.encode(), "text/plain")
    if name == "files":
        return [("note.txt", TEXT.encode(), "text/plain")]
    if name == "documents":
        return [TEXT]
    if name == "metadata":
        return {"user_id": EMAIL}
    return EMAIL if name in IDENTIFIERS else TEXT


def _filler(name: str, param: inspect.Parameter):
    """A harmless value for a required parameter that is not under test."""
    if name in FILE_PARAMS:
        return ("a.bin", b"x", "application/octet-stream")
    if name == "messages":
        return [{"role": "user", "content": "hi"}]
    a = str(param.annotation)
    if "int" in a and "Iterable" not in a:
        return 1
    if "float" in a:
        return 1.0
    if "bool" in a:
        return False
    if "Iterable" in a or "List" in a or "Sequence" in a:
        return []
    if "Dict" in a or "Mapping" in a:
        return {}
    return "x"


def _calls(obj, path, seen, out, depth=0):
    """(call path, bound method, parameters, content field) for every
    method under obj that takes one of the CONTENT parameters."""
    if depth > 6 or id(obj) in seen:
        return
    seen.add(id(obj))
    for name in dir(type(obj)):
        if name.startswith("_") or name in ("with_raw_response", "with_streaming_response"):
            continue
        if depth == 0 and name in RAW_HELPERS:
            continue
        try:
            attr = getattr(type(obj), name)
        except Exception:  # noqa: BLE001
            continue
        if isinstance(attr, property) or type(attr).__name__ == "cached_property":
            try:
                val = getattr(obj, name)
            except Exception:  # noqa: BLE001 - a part that needs an optional package
                continue
            if type(val).__module__.startswith(("openai.resources", "anthropic.resources")):
                _calls(val, path + [name], seen, out, depth + 1)
        elif inspect.isfunction(attr):
            try:
                params = inspect.signature(attr).parameters
            except (TypeError, ValueError):
                continue
            for field in CONTENT:
                if field in params:
                    out.append((".".join(path + [name]), getattr(obj, name), params, field))


def _consume(result) -> None:
    """Open a stream or stream manager, so its request is sent."""
    try:
        if hasattr(result, "__enter__"):
            with result as s:
                for _ in s:
                    break
        elif hasattr(result, "__iter__") and not isinstance(result, (str, bytes, dict)):
            for _ in result:
                break
    except Exception:  # noqa: BLE001 - the fake server answers 500
        pass


# Fields next to the content that can say who the user is.
IDENTIFIERS = ("metadata", "user", "safety_identifier", "prompt_cache_key")


def _survey(sdk: str, *, beside: bool = False):
    """Call every content method of a protected client once per field.
    Returns {(call, field): "leak" | "safe" | "not sent"}. ``beside``: with
    the text not in that field, but in what stands next to it: identifiers,
    and each field given in ``extra_body``."""
    mod = importlib.import_module(sdk)
    base = importlib.import_module(f"{sdk}._base_client")
    httpx = getattr(base, "httpx2", None) or base.httpx
    sent: list[bytes] = []

    def handler(request):
        sent.append(request.read())
        return httpx.Response(500, json={"error": {"message": "test", "type": "test"}})

    http = httpx.Client(transport=httpx.MockTransport(handler))
    provider = TracerProvider()
    ward = Ward({}, tracer=provider.get_tracer("taintward"), llm_jurisdiction="us")
    if sdk == "openai":
        client = protect_openai(mod.OpenAI(api_key="test", base_url="http://fake.local/v1",
                                           max_retries=0, http_client=http), ward=ward)
    else:
        client = protect_anthropic(mod.Anthropic(api_key="test", base_url="http://fake.local",
                                                 max_retries=0, http_client=http), ward=ward)
    calls: list = []
    _calls(client, [], set(), calls)
    if beside:
        calls = [(path, method, params, name) for path, method, params in
                 {path: (path, method, params) for path, method, params, _ in calls}.values()
                 for name in (*(n for n in IDENTIFIERS if n in params), *(
                     f"extra_body.{n}" for n in (*IDENTIFIERS, *(c for c in CONTENT if c in params and c != "file"))
                     if "extra_body" in params))]
    found = {}
    for path, method, params, field in calls:
        args, kwargs = [], {}
        extra = field.removeprefix("extra_body.")
        if extra != field:
            kwargs["extra_body"] = {extra: _value(extra)}
        for name, p in params.items():
            if name == "self" or name in kwargs or p.kind in (p.VAR_KEYWORD, p.VAR_POSITIONAL):
                continue
            if name == field:
                val = _value(field)
            elif p.default is not p.empty and not (name == "input" and field != "input"):
                continue
            else:
                val = "hello" if name == "input" else _filler(name, p)
            if p.kind == p.POSITIONAL_ONLY:
                args.append(val)
            else:
                kwargs[name] = val
        for name, val in (("model", "m"), ("max_tokens", 1)):
            if name in params and name not in kwargs:
                kwargs[name] = val
        before = len(sent)
        try:
            _consume(method(*args, **kwargs))
        except Exception:  # noqa: BLE001 - errors after the request are expected
            pass
        out = b"".join(sent[before:])
        if len(sent) == before:
            found[(path, field)] = "not sent"
        elif SSN.encode() in out or EMAIL.encode() in out:
            found[(path, field)] = "leak"
        else:
            found[(path, field)] = "safe"
    provider.shutdown()
    return found


# Calls this test cannot make send a request: their reason.
CANNOT_CALL = {
    ("openai", "audio.voices.create", "prompt"): "needs a real audio sample",
    ("openai", "beta.agents.environments.files.prepare", "files"): "takes a mapping of paths",
    ("openai", "beta.agents.environments.files.upload", "file"): "needs an absolute agent path",
    ("openai", "beta.agents.environments.templates.create", "files"): "takes file ids",
    ("openai", "beta.agents.environments.templates.update", "files"): "takes file ids",
    ("openai", "uploads.upload_file_chunked", "file"): "reads a file from disk",
    ("openai", "vector_stores.file_batches.create", "files"): "takes file ids",
    ("openai", "vector_stores.file_batches.create_and_poll", "files"): "takes file ids",
    ("anthropic", "beta.messages.thread", "messages"):
        "returns a thread, which sends when it gets a message (see test_stored_conversations.py)",
}


@pytest.mark.parametrize("sdk", [pytest.param(s, marks=needs[s]) for s in ("openai", "anthropic")])
def test_every_content_call_is_covered_or_listed(sdk):
    found = _survey(sdk)
    assert found, "no SDK calls found: the walk is broken"
    leaks = {k for k, v in found.items() if v == "leak"}
    listed = {(c, f) for (s, c, f) in NOT_COVERED if s == sdk and (c, f) in found}
    new = sorted(leaks - listed)
    assert not new, (f"{sdk} calls that send raw personal data and are not covered: {new}. "
                     "Protect them in llm_clients.py, or add them to NOT_COVERED with the reason.")
    stale = sorted(listed - leaks)
    assert not stale, (f"listed as not covered but no longer leaking in {sdk}: "
                       f"{stale}. Take them off NOT_COVERED (and the docs).")
    unsent = {k for k, v in found.items() if v == "not sent"}
    cannot = {(c, f) for (s, c, f) in CANNOT_CALL if s == sdk and (c, f) in found}
    assert unsent == cannot, (f"{sdk} calls this test could not make: new {sorted(unsent - cannot)}, "
                              f"now callable {sorted(cannot - unsent)}")
    # The calls people use most must be among the checked, safe ones.
    must = {"openai": [("chat.completions.create", "messages"), ("responses.create", "input"),
                       ("completions.create", "prompt"), ("embeddings.create", "input"),
                       ("moderations.create", "input"), ("beta.chat.completions.create", "messages")],
            "anthropic": [("messages.create", "messages"), ("messages.create", "system"),
                          ("messages.count_tokens", "messages"), ("beta.messages.create", "messages")]}
    for key in must[sdk]:
        assert found.get(key) == "safe", f"{sdk} {key}: {found.get(key)}"


@pytest.mark.parametrize("sdk", [pytest.param(s, marks=needs[s]) for s in ("openai", "anthropic")])
def test_what_stands_next_to_the_content_is_covered_too(sdk):
    """For each call whose content is covered."""
    content = _survey(sdk)
    covered = {c for c, _ in content} - {c for (c, _), v in content.items() if v != "safe"}
    found = {k: v for k, v in _survey(sdk, beside=True).items() if k[0] in covered}
    assert len(found) > 20
    assert sorted(k for k, v in found.items() if v == "leak") == []
