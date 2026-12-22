"""How the gateway reads and redacts tool results, and how often it detects.

* A text block that holds a JSON object or array (what an MCP server sends
  for a tool that returns a dict) is read as JSON: keys count as context,
  each value is redacted on its own, and the text is written back in its
  own style. A big one is no longer one value over the size limit that
  gets masked whole.
* JSON text with a key twice in one object, or nested very deep, is read
  as plain text, as before.
* Each value is detected once per call: redaction and masking reuse what
  detection found.
* Small payloads are handled on the event loop, big ones in a thread.

If one of these goes back to how it was, a test here fails.
"""

from __future__ import annotations

import json
import os
import sys

import anyio
import pytest

os.environ.setdefault("TAINTWARD_ALLOW_DEMO_KEY", "1")

pytest.importorskip("mcp")

from mcp import Client  # noqa: E402
from mcp.server import MCPServer  # noqa: E402
from opentelemetry.sdk.trace import TracerProvider  # noqa: E402
from opentelemetry.sdk.trace.export import SimpleSpanProcessor  # noqa: E402
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (  # noqa: E402
    InMemorySpanExporter,
)

from taintward.gateway import Gateway, parse_config  # noqa: E402
from taintward.gateway import server as S  # noqa: E402
from taintward.sdk import detect  # noqa: E402

SSN = "234-12-1234"
LOWER_NAME = "helmar biyikli"  # lower case: only the full_name key finds it

up = MCPServer("rows")


def _rows(n: int) -> list[dict]:
    return [{"id": i, "full_name": LOWER_NAME, "plan": "pro", "ssn": SSN} for i in range(n)]


@up.tool()
def get_rows(n: int) -> dict:
    return {"rows": _rows(n)}


@up.tool(structured_output=False)
def raw(text: str) -> str:
    return text


def _run(body):
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    cfg = parse_config({
        "upstreams": [{"name": "rows", "command": sys.executable, "args": ["-c", "pass"]}],
        "defaults": {"destination": "external", "mode": "redact"},
    })
    cfg.upstreams[0].server_object = up
    server = Gateway(cfg, tracer=provider.get_tracer("test")).build_server()
    out: dict = {}

    async def main():
        async with Client(server) as client:
            await body(client, out)

    anyio.run(main)
    return out, exporter


def _call(tool: str, args: dict):
    async def body(client, out):
        out["result"] = await client.call_tool(tool, args)

    out, exporter = _run(body)
    return out["result"], exporter


@pytest.fixture(autouse=True)
def _fresh():
    detect.clear_cache()
    yield
    detect.clear_cache()


# --- JSON text is read as JSON ----------------------------------------------------

def test_json_text_result_is_redacted_value_by_value():
    result, _ = _call("get_rows", {"n": 3})
    (block,) = result.content
    rows = json.loads(block.text)["rows"]
    assert [r["plan"] for r in rows] == ["pro"] * 3  # the rest is kept
    assert [r["id"] for r in rows] == [0, 1, 2]
    # Found only because the full_name key says it is a name: read as one
    # string, the lower-case name was never found and reached the agent.
    assert LOWER_NAME not in block.text and SSN not in block.text
    assert block.text.startswith('{\n  "rows": [\n    {\n      "id": 0,')  # its own style


def test_big_json_result_is_not_masked_whole(monkeypatch):
    # Over the per-value size limit, one string is masked whole: the agent
    # got "[SECRET]" instead of its rows.
    monkeypatch.setenv("TAINTWARD_DETECT_MAX_CHARS", "2000")
    result, _ = _call("get_rows", {"n": 40})
    text = result.content[0].text
    assert len(text) > 2000
    rows = json.loads(text)["rows"]
    assert len(rows) == 40 and all(r["plan"] == "pro" for r in rows)
    assert SSN not in text


@pytest.mark.parametrize("wrap", [
    lambda record: json.dumps({"content": [{"type": "text", "text": record}]}),  # another server's result
    lambda record: "Customer: " + record,
    lambda record: "```json\n" + record + "\n```",
])
def test_a_record_inside_a_string_or_text_is_masked(wrap):
    # Only their keys say that these two are a name and a password.
    record = {"first_name": "zorblax", "password": "hunter2-Zebra", "note": "ok"}
    result, exporter = _call("raw", {"text": wrap(json.dumps(record))})
    text = result.content[0].text
    stored = str([dict(s.attributes) for s in exporter.get_finished_spans()])
    for secret in ("zorblax", "hunter2-Zebra"):
        assert secret not in text and secret not in stored
    assert "ok" in text and wrap("X").split("X")[0] in text


def test_duplicate_keys_are_read_as_text():
    # Parsed, only the last "note" would be read and the SSN in the first
    # one would go to the agent unread.
    text = '{"note": "SSN %s on file", "note": "ok"}' % SSN
    assert S._json_text(text) is None
    result, _ = _call("raw", {"text": text})
    assert SSN not in result.content[0].text


def test_deep_json_is_read_as_text():
    text = "[" * 150 + '{"ssn": "%s"}' % SSN + "]" * 150
    assert S._json_text(text) is None
    assert S._json_text("[" * 50 + "{}" + "]" * 50) is not None
    result, _ = _call("raw", {"text": text})
    assert not result.is_error and SSN not in result.content[0].text


@pytest.mark.parametrize("text", ["", "plain words", '"a json string"', "12", "{not json",
                                  '{"a": 1} trailing'])
def test_text_that_is_not_a_json_object_stays_text(text):
    assert S._json_text(text) is None


@pytest.mark.parametrize("dump", [
    lambda v: json.dumps(v, indent=2, ensure_ascii=False),
    lambda v: json.dumps(v, indent=4),
    lambda v: json.dumps(v),
    lambda v: json.dumps(v, separators=(",", ":")),
    lambda v: json.dumps(v, ensure_ascii=False, separators=(",", ":")),
])
def test_json_is_written_back_in_its_own_style(dump):
    value = {"name": "José", "rows": [{"a": 1, "b": [1.5, None, True]}], "empty": {}}
    text = dump(value)
    assert S._dumps_like(value, text) == text


def test_text_with_nothing_to_redact_is_returned_as_is():
    text = '{ "plan" :"pro",   "seats": 3 }'  # a style _dumps_like does not write
    assert S._redact_text(text, "llm") is text


def test_span_stores_the_text_block_as_masked_text():
    _, exporter = _call("get_rows", {"n": 2})
    (span,) = [s for s in exporter.get_finished_spans() if s.name.startswith("taintward.gateway")]
    stored = json.loads(span.attributes["gen_ai.tool.call.result"])
    assert isinstance(stored, list) and isinstance(stored[0], str)
    assert json.loads(stored[0])["rows"][0]["plan"] == "pro"
    for v in span.attributes.values():
        assert SSN not in str(v) and LOWER_NAME not in str(v)


# --- each value is detected once per call ----------------------------------------------

def test_each_value_is_detected_once_per_call(monkeypatch):
    seen: list[str] = []
    real = detect._analyze

    def spy(items, threshold):
        seen.extend(text for text, _ in items)
        return real(items, threshold)

    monkeypatch.setattr(detect, "_analyze", spy)
    result, _ = _call("get_rows", {"n": 5})
    assert SSN not in result.content[0].text
    # Detection, redaction for the agent and masking for the span: one pass
    # over the result, not three (the old gateway detected it again for each).
    calls = [seen.count(v) for v in (SSN, LOWER_NAME, "pro")]
    assert calls == [5, 5, 5]  # once per row, all in the one detection pass


# --- inline or in a thread ---------------------------------------------------------

def test_small_payload_inline_big_payload_in_a_thread(monkeypatch):
    hops: list[str] = []
    real = anyio.to_thread.run_sync

    async def spy(fn, *args, **kw):
        hops.append("thread")
        return await real(fn, *args, **kw)

    monkeypatch.setattr(anyio.to_thread, "run_sync", spy)

    async def main():
        monkeypatch.setattr(detect, "_engine", object())  # loaded
        assert await S._run({"a": "small"}, len, "abc") == 3
        assert hops == []
        assert await S._run({"a": "x" * S._INLINE_CHARS}, len, "abc") == 3
        assert hops == ["thread"]
        monkeypatch.setattr(detect, "_engine", None)  # the first call loads the model
        assert await S._run({"a": "small"}, len, "abc") == 3
        assert hops == ["thread", "thread"]

    anyio.run(main)
