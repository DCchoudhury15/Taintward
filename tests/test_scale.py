"""Tests for the large-payload and concurrency work.

* An async tool with a big payload is detected in a worker thread, so the
  event loop keeps serving other tasks, and the result is the same as for a
  sync tool.
* One wrapped call keeps what its input held (a per-call memo), so the
  tool's output does not detect those values again, even when the payload
  is bigger than the LRU cache.
* spaCy runs a big batch over a few threads, with the same result as one.
* ``_walk.at_least`` stops early and also ends on a list that holds itself.

If one of these breaks, a test here fails.
"""

from __future__ import annotations

import asyncio
import random
import threading

import pytest
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from taintward.sdk import _walk, detect
from taintward.sdk import instrumentation as instr

FIRST = ["Maria", "James", "Priya", "Lukas", "Sofia", "Wei", "Daniel", "Aisha", "Kenji", "Elena"]
LAST = ["Garcia", "Chen", "Khan", "Muller", "Johnson", "Okafor", "Rossi", "Tanaka", "Silva"]

# Random ids that differ on every run, so they are left out when two spans are compared.
_RANDOM_ATTRS = ("taintward.taint.id", "taintward.taint.source_span")


def _analyzer_available() -> bool:
    try:
        detect._get_analyzer()
        return True
    except Exception:
        return False


needs_presidio = pytest.mark.skipif(not _analyzer_available(),
                                    reason="Presidio / spaCy model not installed")


def _rows(n: int, seed: int = 1) -> list[dict]:
    r = random.Random(seed)
    rows = []
    for i in range(n):
        first, last = r.choice(FIRST), r.choice(LAST)
        rows.append({
            "id": 10_000 + i,
            "name": f"{first} {last}",
            "email": f"{first.lower()}.{last.lower()}{i}@example.com",
            "ssn": f"{r.randint(100, 665)}-{r.randint(10, 99)}-{r.randint(1000, 9999)}",
            "note": "customer asked about the refund",
        })
    return rows


@pytest.fixture
def tracing():
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    yield provider.get_tracer("test-scale"), exporter
    instr.end_run()


def _span_attrs(exporter) -> dict:
    (span,) = exporter.get_finished_spans()
    return {k: v for k, v in span.attributes.items() if k not in _RANDOM_ATTRS}


# --- async tools: off the event loop ------------------------------------------


def _detect_threads(monkeypatch) -> list[str]:
    """Record the thread every detect_mapping call runs on."""
    names: list[str] = []
    orig = instr.detect_mapping

    def spy(payload):
        names.append(threading.current_thread().name)
        return orig(payload)

    monkeypatch.setattr(instr, "detect_mapping", spy)
    return names


def test_async_tool_with_big_payload_is_detected_off_the_loop(tracing, monkeypatch):
    tracer, _ = tracing
    names = _detect_threads(monkeypatch)

    @instr.instrument_tool("big", destination=instr.DEST_EXTERNAL, tracer=tracer)
    async def big(rows):
        return rows

    loop_thread: list[str] = []

    async def main():
        loop_thread.append(threading.current_thread().name)
        return await big(_rows(200))

    asyncio.run(main())
    assert len(names) == 2  # input and output
    assert all(n != loop_thread[0] for n in names), names


def test_async_tool_with_small_payload_stays_on_the_loop(tracing, monkeypatch):
    tracer, _ = tracing
    names = _detect_threads(monkeypatch)

    @instr.instrument_tool("small", destination=instr.DEST_EXTERNAL, tracer=tracer)
    async def small(x):
        return x

    loop_thread: list[str] = []

    async def main():
        loop_thread.append(threading.current_thread().name)
        return await small({"note": "hello"})

    asyncio.run(main())
    assert names == [loop_thread[0]] * 2


def test_event_loop_keeps_running_during_a_big_scan(tracing):
    """Another task gets to run while a big payload is being detected."""
    tracer, _ = tracing
    ticks_during: list[int] = []

    @instr.instrument_tool("big", destination=instr.DEST_EXTERNAL, tracer=tracer)
    async def big(rows):
        return rows

    async def main():
        ticks = 0
        done = False

        async def ticker():
            nonlocal ticks
            while not done:
                await asyncio.sleep(0)
                ticks += 1

        t = asyncio.create_task(ticker())
        await asyncio.sleep(0)
        start = ticks
        await big(_rows(400, seed=2))
        ticks_during.append(ticks - start)
        done = True
        await t

    detect.clear_cache()
    asyncio.run(main())
    assert ticks_during[0] > 10


@needs_presidio
def test_async_and_sync_tools_store_the_same_thing(tracing):
    tracer, exporter = tracing
    rows = _rows(300, seed=3)

    @instr.instrument_tool("t", destination=instr.DEST_EXTERNAL, tracer=tracer)
    def sync_tool(rows):
        return rows

    @instr.instrument_tool("t", destination=instr.DEST_EXTERNAL, tracer=tracer)
    async def async_tool(rows):
        return rows

    detect.clear_cache()
    got_sync = sync_tool(rows)
    sync_attrs = _span_attrs(exporter)
    exporter.clear()
    instr.end_run()
    detect.clear_cache()
    got_async = asyncio.run(async_tool(rows))
    async_attrs = _span_attrs(exporter)
    assert got_sync == got_async
    assert sync_attrs == async_attrs
    assert "536" not in async_attrs["gen_ai.tool.call.result"] or "[PII]" in async_attrs[
        "gen_ai.tool.call.result"]
    assert async_attrs["taintward.redacted"] is True


def test_fail_closed_still_refuses_an_async_tool(tracing, monkeypatch):
    tracer, _ = tracing
    monkeypatch.setattr(instr, "FAIL_CLOSED", True)
    monkeypatch.setattr(detect, "is_degraded", lambda: True)
    called = []

    @instr.instrument_tool("ext", destination=instr.DEST_EXTERNAL, tracer=tracer)
    async def ext(rows):
        called.append(1)
        return rows

    with pytest.raises(detect.DetectionDegradedError):
        asyncio.run(ext(_rows(200)))
    assert called == []


# --- one memo per wrapped call ------------------------------------------------


@needs_presidio
def test_output_does_not_detect_the_input_again(tracing, monkeypatch):
    """With a cache far smaller than the payload, the tool's output (here
    the redacted input) only detects the values the redaction made."""
    tracer, _ = tracing
    monkeypatch.setattr(detect, "_CACHE_SIZE", 8)
    engine = detect._get_engine()
    scanned: list[int] = []
    orig = type(engine).run_context

    def spy(segs):
        scanned.append(len(segs))
        return orig(segs)

    monkeypatch.setattr(type(engine), "run_context", staticmethod(spy))

    @instr.instrument_tool("echo", destination=instr.DEST_EXTERNAL, tracer=tracer)
    def echo(rows):
        return rows

    detect.clear_cache()
    echo(_rows(120, seed=4))
    assert len(scanned) == 2
    first, second = scanned
    assert first > 300
    assert second <= 5  # "[PII]" and the like, not the 300+ values again


@needs_presidio
def test_memo_is_dropped_when_the_call_ends(tracing):
    tracer, _ = tracing
    seen = []

    @instr.instrument_tool("echo", destination=instr.DEST_EXTERNAL, tracer=tracer)
    def echo(rows):
        seen.append(instr._CURRENT_CALL.get())
        return rows

    echo(_rows(5))
    assert seen[0] is not None and seen[0]._memo == {}


# --- spaCy over a few threads ---------------------------------------------------


@needs_presidio
def test_spacy_threads_give_the_same_result(monkeypatch):
    engine = detect._get_engine()
    if engine.nlp is None:
        pytest.skip("regex-only mode")
    r = random.Random(5)
    names = [f"{r.choice(FIRST)} {r.choice(LAST)}" for _ in range(3000)]
    texts = [f"Please ask {n} to call back about order {i}." for i, n in enumerate(names)]
    used: list[int] = []
    orig = detect._run_spacy

    def spy(nlp, disable, packs):
        used.append(detect.ner_threads())
        return orig(nlp, disable, packs)

    monkeypatch.setattr(detect, "_run_spacy", spy)
    results = {}
    for n in ("1", "4"):
        monkeypatch.setenv("TAINTWARD_NER_THREADS", n)
        detect.clear_cache()
        results[n] = [(t, [(d.entity_type, d.start, d.end) for d in ds])
                      for t, ds in detect.detect_leaves(texts)]
    detect.clear_cache()
    assert 4 in used and 1 in used
    assert results["1"] == results["4"]
    assert sum(1 for _, ds in results["4"] if any(e == "PERSON" for e, _, _ in ds)) > 1000


def test_run_spacy_keeps_order_and_splits_big_batches(monkeypatch):
    calls: list[tuple[bool, list[str]]] = []

    class FakeNlp:
        def pipe(self, texts, disable, batch_size):
            texts = list(texts)
            calls.append((threading.current_thread() is threading.main_thread(), texts))
            return [t.upper() for t in texts]

    texts = [f"pack {i} " + "x" * 5000 for i in range(7)]
    monkeypatch.setenv("TAINTWARD_NER_THREADS", "3")
    out = list(detect._run_spacy(FakeNlp(), [], texts))
    assert out == [t.upper() for t in texts]
    assert sorted(len(group) for _, group in calls) == [1, 3, 3]  # 7 packs in 3 groups
    assert sorted(t for _, group in calls for t in group) == sorted(texts)
    assert [main for main, _ in calls].count(True) == 1  # the other two on helper threads
    monkeypatch.setenv("TAINTWARD_NER_THREADS", "1")
    calls.clear()
    assert list(detect._run_spacy(FakeNlp(), [], texts)) == [t.upper() for t in texts]
    assert len(calls) == 1
    calls.clear()
    monkeypatch.setenv("TAINTWARD_NER_THREADS", "3")
    small = ["one short pack", "and another"]
    assert list(detect._run_spacy(FakeNlp(), [], small)) == [t.upper() for t in small]
    assert len(calls) == 1  # under the size where threads pay off


def test_run_spacy_raises_an_error_from_a_helper_thread(monkeypatch):
    class Broken:
        def pipe(self, texts, disable, batch_size):
            texts = list(texts)
            if threading.current_thread() is not threading.main_thread():
                raise ValueError("model broke")
            return texts

    monkeypatch.setenv("TAINTWARD_NER_THREADS", "2")
    with pytest.raises(ValueError, match="model broke"):
        detect._run_spacy(Broken(), [], ["x" * 9000, "y" * 9000])


def test_ner_threads_setting(monkeypatch):
    monkeypatch.setenv("TAINTWARD_NER_THREADS", "6")
    assert detect.ner_threads() == 6
    monkeypatch.setenv("TAINTWARD_NER_THREADS", "0")
    assert detect.ner_threads() == 1
    monkeypatch.setenv("TAINTWARD_NER_THREADS", "lots")
    assert 1 <= detect.ner_threads() <= 2
    monkeypatch.delenv("TAINTWARD_NER_THREADS")
    assert 1 <= detect.ner_threads() <= 2


# --- payload size check -------------------------------------------------------


def test_at_least_counts_strings_and_stops_early():
    assert _walk.at_least({"a": "x" * 50}, 50)
    assert not _walk.at_least({"a": "x" * 40}, 50)
    assert _walk.at_least([["y" * 30], ("z" * 30,)], 60)
    assert not _walk.at_least([1, 2, 3], 100)
    assert _walk.at_least({"key" * 20: 1}, 60)  # dict keys count too


def test_at_least_ends_on_a_list_that_holds_itself():
    loop: list = []
    loop.append(loop)
    assert _walk.at_least(loop, 1000)
