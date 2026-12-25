"""A real value that is put back into JSON gets JSON's escapes there, also when
the JSON is only a part of the answer (a code block, JSON lines, after some
words) or comes in as a stream that nobody announced as JSON.

``Dwayne "Rock" Stone`` in ``{"name": "<PERSON_1>"}`` gave a text that no
program could read, unless the whole answer was one JSON document.
"""

from __future__ import annotations

import json
import random
import time

import pytest

from taintward.sdk.placeholders import PlaceholderMap, StreamRestorer

NAME, ADDRESS, LOGIN = 'Dwayne "Rock" Stone', "12 Main St\nSpringfield", "CORP\\bob"


def _map() -> PlaceholderMap:
    pmap = PlaceholderMap()
    for value, kind in ((NAME, "PERSON"), (ADDRESS, "LOCATION"), (LOGIN, "ID_NUMBER"), ("Zo\u00eb", "PERSON")):
        pmap.placeholder_for(value, kind)
    return pmap


P, A, L, Z = "<PERSON_1>", "<LOCATION_1>", "<ID_NUMBER_1>", "<PERSON_2>"
DOC = {"name": P, "to": [f"{Z} and {P}", {"home": A, L: 1}], "n": [1, -2.5e3, True, None, {}, []], "e": 'a "b" \\ c\n'}
REAL = {"name": NAME, "to": [f"Zo\u00eb and {NAME}", {"home": ADDRESS, LOGIN: 1}], "n": DOC["n"], "e": DOC["e"]}

# How JSON can stand in an answer, and how a program takes it out.
ANSWERS = {
    "the whole answer": (lambda d: d, lambda t: t),
    "a code block": (lambda d: f"Here you go, {P}:\n```json\n{d}\n```\nBye {P}", lambda t: t.split("```json\n")[1].split("\n```")[0]),
    "an indented code block": (lambda d: "1. This:\n   ```\n   " + d.replace("\n", "\n   ") + "\n   ```", lambda t: t.split("```")[1]),
    "after some words": (lambda d: f"The result is {d}", lambda t: t.removeprefix("The result is ")),
    "JSON lines": (lambda d: '{"id": 1}\n' + json.dumps(json.loads(d)) + '\n{"id": 2}', lambda t: t.split("\n")[1]),
    "after a broken one": (lambda d: '{"a": oops, "b": "x\n' + d, lambda t: t.split("\n", 1)[1]),
    "after a Markdown list": (lambda d: f'- [x] done\n- [1] "{Z}"\n- [Agent]: hi {{name}}\n{d}', lambda t: t.split("{name}\n")[1]),
    "an assignment": (lambda d: f"const x = {d}", lambda t: t.removeprefix("const x = ")),
}
WRITTEN = {"compact": lambda d: json.dumps(d, separators=(",", ":")), "indented": lambda d: json.dumps(d, indent=2),
           "a list": lambda d: json.dumps([d["name"], d])}


def _pieces(text: str, rnd: random.Random, size: int) -> list[str]:
    out, at = [], 0
    while at < len(text):
        n = size or rnd.randint(1, 9)
        out.append(text[at:at + n])
        at += n
    return out


def _stream(pmap: PlaceholderMap, text: str, size: int, mode: str = "text") -> str:
    restorer = StreamRestorer(pmap, mode)
    rnd = random.Random(len(text))
    return "".join([*map(restorer.push, _pieces(text, rnd, size)), restorer.flush()])


@pytest.mark.parametrize("how", ANSWERS)
@pytest.mark.parametrize("written", WRITTEN)
def test_json_in_an_answer_stays_json(how, written):
    put, take = ANSWERS[how]
    text = put(WRITTEN[written](DOC))
    want = [NAME, REAL] if written == "a list" else REAL
    pmap = _map()
    assert json.loads(take(pmap.restore_text(text))) == want
    for size in (0, 1, 2, 5, 1000):
        assert json.loads(take(_stream(pmap, text, size))) == want, size


@pytest.mark.parametrize("how", ["a code block", "after some words", "JSON lines"])
def test_json_in_a_string_of_json(how):
    """Both escapes, also when the inner document is a part of a longer text."""
    put, take = ANSWERS[how]
    log = put(json.dumps({"name": P, "home": A}))
    args = json.dumps({"content": log, "to": P})
    pmap = _map()
    got = [pmap.restore_text(args), pmap.restore_json(args), "".join(
        [pmap.restore_json_fragment(args[:30]), pmap.restore_json_fragment(args[30:], args[:30])])]
    got += [_stream(pmap, args, size, mode) for size in (0, 1, 3) for mode in ("json", "text")]
    for text in got:
        doc = json.loads(text)
        assert doc["to"] == NAME
        assert json.loads(take(doc["content"])) == {"name": NAME, "home": ADDRESS}


@pytest.mark.parametrize("text", [
    f'He said "{P}" and left.', f"{{'name': '{P}'}}", f"{{{P}}}", f"[{P}]", f'["x"] {P}', f'{{"a": 1}} "{P}"',
    f'{{"a": "b"}}\n{P}\n', f'"name": "{P}"', f'{{"a" "{P}"', f'{{"a": "b\n{P}', f'["Attention" by {P}', f'x = "{P}"',
    f'{{"a": tru {P}', f'{{"a": {P}}}', f'[1, {P}]',
])
def test_text_that_is_no_json_gets_the_value_as_it_is(text):
    pmap = _map()
    want = text.replace(P, NAME)
    assert pmap.restore_text(text) == want
    for size in (0, 1, 2, 1000):
        assert _stream(pmap, text, size) == want


def test_a_text_with_json_comes_back_the_same():
    """Redacted and restored again: the escapes are where they were."""
    from taintward.sdk.destinations import DEST_LLM
    from taintward.sdk.integrations._payload import redact_structure

    pmap = _map()
    for text in (f'INFO {json.dumps({"id": 1, "full_name": NAME})} ok', "```\n" + json.dumps({"a": NAME}, indent=1) + "\n```",
                 f'{{"id": 1}}\n{json.dumps({"home": ADDRESS, "login": LOGIN})}'):
        out = redact_structure({"role": "user", "content": text}, DEST_LLM, pmap)["content"]
        assert "Rock" not in out and "Main" not in out and "bob" not in out, out
        assert pmap.restore_text(out) == text
        assert _stream(pmap, out, 3) == text


def test_a_long_answer_is_restored_in_time():
    pmap = _map()
    texts = {
        "rows": "\n".join(json.dumps({"id": i, "name": P, "home": A}) for i in range(2_000)),
        "one string": json.dumps({"note": f"{P}, " * 2_000}),
        "a string in a string": "x " + json.dumps({"note": json.dumps({"a": f"{P}, " * 2_000})}),
        "open brackets": "[" * 60_000 + f'"{P}"', "broken documents": '{"a" ' * 20_000 + P,
        "no documents": f"[ {P} " * 2_000, "spaces": "[" + " " * 60_000 + P, "a long word": "[" + "a." * 30_000 + P,
        "backslashes": '["' + "\\" * 60_000 + P,
    }
    for name, text in texts.items():
        start = time.perf_counter()
        pmap.restore_text(text)
        whole = time.perf_counter()
        restorer = StreamRestorer(pmap)
        for i in range(0, len(text), 200):
            restorer.push(text[i:i + 200])
        restorer.flush()
        assert whole - start < 4 and time.perf_counter() - whole < 8, (name, whole - start, time.perf_counter() - whole)
