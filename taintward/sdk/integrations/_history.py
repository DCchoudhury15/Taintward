"""One conversation in an LLM request.

What was sent for a message has to stay the same when the conversation goes
on. A provider's prompt cache starts over from the first message that
changed. Claude signs its thinking blocks together with everything in front
of them, and refuses a request (a 400 error, then on every later request of
the conversation) when the system prompt or an earlier message is not what
it was. So, for Claude (``steady``):

* A message is redacted with what is known up to its own turn. Nothing that
  comes later in the conversation changes it. (A vault can also know values
  of messages that are not there any more. They are known from the start.)
* In a run, the map also learns values from other calls. A message that was
  sent before is redacted the way it was then: the provider has that text.
* The parts of an answer up to its last signed thinking block go back as the
  model wrote them, when the app sends back what it got (``remember``). If it
  changed them, or if another process got the answer, they are redacted like
  all other text: Taintward cannot know then who wrote what is in them.
* The line that asks the model to copy placeholders stays in one place.

For other providers, everything that is known in a request is replaced in all
of its messages.

The model can also know placeholders that a request does not show: from its own
thoughts, or from messages that the application has left out since then. So each
value has to keep its name, and no other value can get that one. For each answer
with a signed or encrypted part, this process remembers the names of that moment
(``_NAMES``). The values are not in there, only a hash of each. A later request
with that answer in it goes on from there (``map_for``), also in another run.

A provider can also keep the conversation itself. A request then holds only the
new messages and the id of the answer that it goes on from, so this process
remembers the map with that id, with the values (``History.keep``).

It can also write a summary of a long conversation (``compaction``), which then
stands in place of the messages. Claude's goes back as the model wrote it, and
messages that are kept behind it stay as they were (``History.remember``).
OpenAI encrypts its summaries, and the model's reasoning: only the model can
read which placeholders are in them.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import secrets
import threading
from collections import OrderedDict
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Collection, Iterable, Iterator, Mapping, Sequence

from taintward.sdk import _walk
from taintward.sdk import placeholders as ph
from taintward.sdk.destinations import DEST_LLM, DEST_LOG
from taintward.sdk.detect import detect_leaves, detection_scope
from taintward.sdk.integrations._payload import get, redact_structure, to_plain
from taintward.sdk.integrations._settings import (
    MESSAGE_FIELDS,
    SYSTEM_FIELDS,
    kind,
    redact_field,
)
from taintward.sdk.redact import has_known

log = logging.getLogger("taintward.sdk")

ANSWER_ROLES = frozenset({"assistant", "ai", "model"})


def is_claude(model: Any) -> bool | None:
    """By the model's name. None: it can be an alias."""
    name = str(model or "").lower()
    return True if "claude" in name else False if "gemini" in name else None


def has_signed(parts: Any) -> bool:
    """Is there a signed thinking block or a summary in the parts of an answer?"""
    return _walk.is_collection(parts) and any(_mark(to_plain(p)) is not None for p in parts)


Own = dict[int, dict]  # position of a part -> what the provider wrote in it


@dataclass
class Turn:
    """One message of a request, or its system prompt."""

    plain: Any  # the message as plain data, without its ``parts``
    # (placeholders, own) -> the redacted message. A field in ``own`` is not
    # read: it goes into the message the way it stands there.
    redact: Callable[[Any, Own], Any]
    parts: Sequence[Any] = ()  # the parts of an answer, as plain data
    answer: bool = False  # the model wrote it
    closed: bool = False  # an answer after which only tool results can follow
    note: bool = True  # the line for the model can go behind it
    results: bool = False  # it has results of tools, see ``has_results``
    more: bool = False  # the next turn is in the same message
    view: Callable[[Any], Any] | None = None  # the redacted message as plain data


_EARLIER = -1000  # the place of a message that is not in this request


@dataclass
class _Told:
    """What the model is told about placeholders, and where. Both depend only
    on the start of the conversation, so they stay when it goes on."""

    names: dict[str, None] = field(default_factory=dict)
    place: int | None = None  # the message that the line goes behind. None: the system prompt
    started: bool = False  # the model has answered
    closed: bool = False  # only tool results can follow its last answer
    fixed: bool = False  # nothing that comes later changes it
    lost: bool = False  # a summary has replaced the message with the line

    def copy(self) -> _Told:
        return replace(self, names=dict(self.names))

    def summarized(self, names: Iterable[str]) -> None:
        """A summary with these placeholders stands in place of all messages
        so far. In the system prompt the line stays. Behind one of those
        messages it is gone, so it is needed again."""
        if self.place is not None or not self.names:
            self.names = dict.fromkeys(names)
            self.lost = self.lost or self.place is not None or bool(self.names)
            self.place, self.fixed = None, False

    def read(self, i: int, turn: Turn, names: Iterable[str], steady: bool, before: _Sent | None = None) -> None:
        """Message ``i`` of the request, with these placeholders in it.
        ``before``: how it was sent earlier, if it has to stay like that.

        ``steady``: a system prompt that was sent without the line stays as
        it is. The line then goes behind the first message with a placeholder,
        whatever comes next. When a summary has replaced that one: behind the
        first message that is new, because the ones that were kept have to
        stay as they were."""
        if self.fixed:
            return
        if turn.answer:
            if self.place is not None or self.names and not (self.started and steady):
                self.fixed = True
            else:
                self.started, self.closed = True, turn.closed
            return
        if self.place is not None and not turn.results:
            return
        self.names.update(dict.fromkeys(names))
        if not (steady and self.names and self.started and not self.closed and turn.note):
            return
        if before is not None and not before.line:
            return
        if before is not None:
            self.names = dict.fromkeys(before.line)
        self.place = i  # so far: more results can follow


@dataclass
class _Conversation:
    """One that the provider keeps, up to an answer. Or the one that a summary
    stands for."""

    pmap: Any
    size: int  # of the map
    at: bytes  # a hash of its messages
    told: _Told

    def weight(self) -> int:
        return 500 + self.pmap.weight()


class History:
    """Redacts the messages of one request. ``to``: the provider.
    ``steady``: does it need the earlier messages unchanged? None: if there is
    a signed thinking block in them. ``after``: the provider keeps the earlier
    messages, see ``goes_on_from``. ``keeps_system``: and the system prompt.
    ``counts``: the messages are only counted, the model does not see them.
    ``cut``: the request asks for a summary of the messages. They can be the
    start of a longer conversation, so the last ones can have been sent, too."""

    def __init__(self, pmap: Any, *, to: str = "", steady: bool | None = None, after: str | None = None,
                 keeps_system: bool = False, counts: bool = False, cut: bool = False) -> None:
        self.pmap = pmap
        self.to = to
        self.steady = steady
        self._told = _Told(started=after is not None)
        self._at = _digest([to, after])
        self._after, self._keeps_system = after, keeps_system
        self._counts, self._cut = counts, cut
        self._count = 0
        self._basis: Any = None  # the entry in ``_KEPT`` that this request goes on from
        self._asked: tuple[str, Mapping] = ("", {})  # see ``history_for``
        kept = self._go_on(after) if after is not None else None
        if kept is not None:
            self._told = kept.told.copy()
            if self._told.place is not None:
                self._told.place = _EARLIER
        # The messages for the span. What the model wrote itself goes back to
        # the provider as it is, but the span gets it masked.
        self.shown: list = []

    def redact(self, turns: Sequence[Turn], before: int = 0) -> list:
        """The redacted messages, in order. ``before``: so many of the first
        ones are no messages, but a system prompt."""
        self._count -= before
        if self.steady is None:
            self.steady = any(has_signed(turn.parts) for turn in turns)
        groups = self._redact_groups(turns)
        out: list = []
        done: list[tuple[int, _Item, list[str]]] = []
        last = max((n for n, turn in enumerate(turns, 1) if turn.answer), default=0)
        for item in (item for items in groups for item in items):
            names = item.names(self.pmap)
            done.append((self._count, item, names))
            self._read(item, names, self._cut or len(done) < last)
            self.shown.append(item.shown())
            out.append(item.sent)
        if self.pmap is not None and self.steady and not self._counts:
            for i, item, names in done:
                item.keep(names, tuple(self._told.names) if i == self._told.place else ())
        self._count_map()
        return out

    def _key(self, turn: Turn) -> tuple[bytes, _Told | None]:
        """Stands for the conversation up to this message. And what the model
        was told in the messages that a summary in this one replaced."""
        at = _last_summary(turn.parts)
        if at is None:
            self._at = _digest([turn.answer, turn.plain, turn.parts], self._at)
            return self._at, None
        # The messages behind a summary go on from the ones that it replaced,
        # so those that were kept have the same key as before.
        summary = _digest(_mark(turn.parts[at]))
        kept = self._go_on(summary)
        if kept is None:
            self._at = _start(summary)
        key = _digest([turn.answer, turn.plain, turn.parts], self._at)
        rest = turn.parts[at + 1:]
        if rest:
            self._at = _digest([turn.answer, turn.plain, rest], self._at)
        return key, kept.told.copy() if kept is not None else None

    def _go_on(self, key: Any) -> _Conversation | None:
        """Go on from an entry in ``_KEPT``, if it has the same numbers."""
        kept, names, pmap = _KEPT.get(key), _NAMES.get(key), self.pmap
        if kept is None or kept.size and kept.pmap is not pmap and (pmap is None or not (
                pmap.names().go_on_from(names) if names is not None and pmap.subject is None
                else pmap.subject is not None and kept.pmap.subject == pmap.subject)):
            return None
        if pmap is not None and names is not None:
            pmap.reserve_names(names.reserved)
        self._count_map(500)
        self._basis, self._at = key, kept.at
        return kept

    def _read(self, item: _Item, names: list[str], sent: bool) -> None:
        """``sent``: the message was sent before, if it is known here."""
        if item.told is not None:
            self._told = item.told
        told = self._told
        if self.steady and _last_summary(item.turn.parts) is not None:
            told.summarized(names)
        told.read(self._count, item.turn, names, bool(self.steady), item.before if told.lost and sent else None)
        self._count += not item.turn.more

    def _count_map(self, size: int | None = None) -> None:
        """Count the map of an earlier entry in ``_KEPT`` with the size that
        it has now. Or with ``size``, when a newer entry counts it."""
        kept = _KEPT.get(self._basis) if self._basis is not None else None
        if kept is not None and kept.pmap is self.pmap:
            _KEPT.put(self._basis, kept, size or kept.weight())

    def _redact_groups(self, turns: Sequence[Turn]) -> list[list[_Item]]:
        pmap, groups = self.pmap, []
        if pmap is not None:
            pmap.load()
            if pmap.forgot():
                _learn(turns, pmap)
        for group in self._groups(turns):
            items = [_Item(turn, *self._key(turn), pmap, bool(self.steady)) for turn in group]
            self._redact_group(items, pmap.unmet if pmap is not None and self.steady else ())
            groups.append((items, frozenset(pmap.unmet) if pmap is not None else frozenset()))
        # Values of earlier runs that no message here gives away. The message
        # that did is gone, so they are known from the start.
        gone = groups[-1][1] if groups and self.steady else frozenset()
        for items, unmet in groups if gone else ():
            if any(has_known(item.text, ph.KnownValues(pmap, gone)) for item in items):
                self._redact_group(items, unmet - gone)
        return [items for items, _ in groups]

    def _groups(self, turns: Sequence[Turn]) -> list[list[Turn]]:
        """Messages that are sent for the first time together."""
        if not self.steady:
            return [list(turns)] if turns else []
        groups: list[list[Turn]] = []
        for turn in turns:
            if groups and not turn.answer and not groups[-1][-1].answer:
                groups[-1].append(turn)
            else:
                groups.append([turn])
        return groups

    def _redact_group(self, items: list[_Item], hidden: Collection[str]) -> None:
        """``hidden``: known values that are not looked for (yet)."""
        pmap = self.pmap
        with detection_scope():
            # In a scope of its own: a value that its key gives away here
            # ({"ssn": 234121234}) is no hit in an earlier message.
            detect_leaves([item.text for item in items])
            if pmap is None:
                for item in items:
                    item.redact(None)
                return
            pmap.reserve([[item.text, list(item.own.values())] for item in items])  # before any value gets a name
            known = ph.KnownValues(pmap, but=hidden) if hidden else pmap
            before = len(pmap), len(hidden)
            new = [item for item in items if not item.again(pmap)]
            for item in new:
                item.redact(known)
            if (len(pmap), len(hidden)) != before:  # a value found in one message is replaced in all of them
                for item in new:
                    item.redact(known)

    def line(self, ward: Any) -> tuple[str, int | None] | None:
        """The line that asks the model to copy the placeholders, and its
        place: None for the system prompt, or the number of the message that
        it goes behind. None: the model does not need it, or has it already."""
        told = self._told
        if not told.names or not getattr(ward, "placeholder_instruction", True):
            return None
        if told.place is not None:
            missing = told.place >= 0
        elif self._after is not None and self._keeps_system:
            missing = False
        else:
            missing = not (self.steady and told.started)
        return (ph.instruction_for(list(told.names)), told.place) if missing else None

    def keep(self, id_: Any, wrote: Sequence[Any] = (), gave: Sequence[Any] = ()) -> None:
        """The provider keeps the conversation with this answer: remember what
        a request that goes on from it needs. ``id_``: see ``kept_as``.
        ``wrote``, ``gave``: the parts of the answer, see ``remember``. If the
        application sends the whole conversation again, they go back as the
        model wrote them."""
        if self.pmap is None or not isinstance(id_, (str, bytes)):
            return
        turn = message_turn({"role": "assistant", "content": list(gave)}, DEST_LLM)
        at = _digest([turn.answer, turn.plain, turn.parts], self._at)
        if wrote:
            _keep_sent(at, _Sent(own=[kept for part, kept in zip(wrote, _compare(wrote, gave))
                                      if signature_of(part) is None]))
        told = self._told.copy()
        told.read(self._count, turn, (), bool(self.steady))
        self._keep(id_, at, told)

    def answered(self, id_: Any, parts: Iterable[Any] = ()) -> None:
        """Like ``keep``, for a request of ``history_for``. ``id_``, ``parts``:
        of the answer. The id only if the provider keeps it."""
        answer = {"id": id_, "output": list(parts)}
        for key in kept_as(*self._asked, answer):
            self.keep(key)
        self.keep_items(*self._asked, answer)

    def keep_items(self, provider: str, request: Mapping, answer: Any) -> None:
        """Remember the names of now for each item of the answer: a later
        request can have just the id of one. The values are not kept, because
        some servers give the same id to items of several conversations."""
        if provider == "openai.responses" and _field(request, "store") is not False and self.pmap is not None:
            for item in _list(get(answer, "output")):
                if _is_id(id_ := get(item, "id")):
                    _keep_names(id_, self.pmap)

    def remember(self, wrote: Sequence[Any], gave: Sequence[Any]) -> None:
        """Remember the signed parts of an answer. ``wrote``: as the provider
        sent them, ``gave``: as the application got them (with the real values).

        Only a hash is kept of a part without a placeholder. No real value is
        kept: a part with a placeholder is kept as the provider sent it. For a
        summary, also what a request needs that has it in place of the messages."""
        start = 0
        for end, part in enumerate(gave, 1):
            mark = _mark(part)
            if mark is None:
                continue
            key, kept = _digest(mark), _compare(wrote[start:end], gave[start:end])
            _ANSWERS.put(key, kept, 200 + sum(map(_size, kept)))
            start = end
            if self.pmap is not None:
                _keep_names(key, self.pmap)
            if self.pmap is not None and is_summary(part):
                # Only behind one with a signature can earlier messages stand.
                self._keep(key, self._at if part.get("signature") else _start(key), self._told.copy())

    def _keep(self, key: Any, at: bytes, told: _Told) -> None:
        self._count_map(500)
        self._basis = key
        kept = _Conversation(self.pmap, len(self.pmap), at, told)
        _KEPT.put(key, kept, kept.weight())
        _keep_names(key, self.pmap)


class _Item:
    """One message on its way out."""

    def __init__(self, turn: Turn, key: bytes, told: _Told | None, pmap: Any, steady: bool) -> None:
        self.turn = turn
        self.key, self.told = key, told  # see ``History._key``
        self.before: _Sent | None = _SENT.get(key) if steady else None
        self.kept = _originals(turn.parts, self.before.own if self.before else (), pmap)
        self.own: Own = {i: _written(turn.parts[i] if fields is None else fields)
                         for i, (_, fields) in self.kept.items()}
        # What is read: all but the parts that go back as the provider wrote them.
        self.text = [turn.plain, *(without(p, self.own.get(i)) for i, p in enumerate(turn.parts))]
        self.sent: Any = None
        self._with: Any = None

    def redact(self, placeholders: Any) -> None:
        self._with = placeholders
        self.sent = self.turn.redact(placeholders, self.own)

    def shown(self) -> Any:
        if not self.own:
            return self.sent
        return self.turn.redact(self._with, {
            i: without(redact_structure({"type": self.turn.parts[i].get("type"), **fields}, DEST_LOG),
                       {"type": None})
            for i, fields in self.own.items()})

    def again(self, pmap: Any) -> bool:
        """Redact the message the way it was sent before, if it was."""
        if self.before is None:
            return False
        self.redact(ph.KnownValues(pmap, self.before.names))
        # Another map can have other numbers: then this is a new message.
        return _digest(self.view()) == self.before.digest

    def names(self, pmap: Any) -> list[str]:
        return [n for n in ph.placeholders_in(self.view()) if n in pmap] if pmap is not None else []

    def keep(self, names: list[str], line: tuple[str, ...]) -> None:
        _keep_sent(self.key, _Sent(tuple(names), _digest(self.view()), [
            kept for i, kept in sorted(self.kept.items())
            if signature_of(self.turn.parts[i]) is None], line))

    def view(self) -> Any:
        return self.turn.view(self.sent) if self.turn.view else self.sent


# --- API requests (plain dicts) ----------------------------------------------


class Request:
    """Redacts the fields of one request. ``GuardedCall`` hands them over one
    at a time, in the order of ``content``: first the system prompt, then the
    messages. A framework with messages of its own gives turns: one for each
    message, or a tuple of them (see ``Turn.more``) that ``join`` puts
    together again."""

    def __init__(self, content: dict, history: History, join: Callable[[list], Any] | None = None) -> None:
        self.content = content
        self.history = history
        self.talk: dict[str, Any] | None = None  # the conversation, redacted
        self._join = join or _join
        self._names = iter(content)
        self._shown: dict[str, Any] = {}

    def redact(self, value: Any, destination: str) -> Any:
        name = next(self._names)
        if self.talk is None:
            self.talk = self._redact_talk(destination)
        return self.talk[name] if name in self.talk else redact_field(
            name, value, destination, self.history.pmap)

    def view(self, sent: dict) -> dict:
        """The request for the span."""
        return {**sent, **self._shown}

    def _redact_talk(self, destination: str) -> dict[str, Any]:
        system = [k for k in self.content if kind(k) in SYSTEM_FIELDS]
        lists = [k for k, v in self.content.items() if kind(k) in MESSAGE_FIELDS and isinstance(v, (list, tuple))]
        messages = {k: [_turns(m, destination) for m in (v if k in lists else [v])]
                    for k, v in self.content.items() if kind(k) in SYSTEM_FIELDS | MESSAGE_FIELDS}
        turns = [replace(turn, more=n < len(pieces), note=turn.note and k not in system)
                 for k, each in messages.items() for pieces in each for n, turn in enumerate(pieces, 1)]

        def fields(redacted: list) -> dict[str, Any]:
            rest = iter(redacted)
            out = {k: [self._join([next(rest) for _ in pieces]) if len(pieces) > 1 else next(rest)
                       for pieces in each] for k, each in messages.items()}
            return {k: each if k in lists else each[0] for k, each in out.items()}
        sent = fields(self.history.redact(turns, before=len(system)))
        self._shown = fields(self.history.shown)
        return sent


def _turns(message: Any, destination: str) -> tuple[Turn, ...]:
    if isinstance(message, Turn):
        return (message,)
    if isinstance(message, tuple) and message and isinstance(message[0], Turn):
        return message
    return tuple(message_turn(piece, destination) for piece in _split(message))


def with_note(content: dict, line: str, place: int, *, inside: bool = False) -> dict:
    """``History.line`` as a text of its own behind a message. ``inside``: as a
    part of that message (the Messages API: a message with tool results can
    end with a text). Else as a user message."""
    field = next(k for k in content if k in MESSAGE_FIELDS)
    messages = content[field]
    messages = [{"role": "user", "content": messages}] if isinstance(messages, str) else list(messages)
    note = ph.note_for(line)
    if inside:
        parts = messages[place].get("content")
        parts = [{"type": "text", "text": parts}] if isinstance(parts, str) else list(parts or [])
        messages[place] = {**messages[place], "content": [*parts, {"type": "text", "text": note}]}
    else:
        messages.insert(place + 1, {"role": "user", "content": note})
    return {**content, field: messages}


def _split(message: Any) -> list:
    """The message. Or, with a summary in it: what is before the summary, the
    summary, and what is behind it, each as a message of its own."""
    parts = get(message, "content")
    if not _walk.is_collection(parts):
        return [message]
    at = [i for i, p in enumerate(parts) if get(p, "type") == "compaction" and is_summary(to_plain(p))]
    if not at:
        return [message]
    message, parts, cut = to_plain(message), list(parts), at[-1]
    return [{**message, "content": piece} for piece in (parts[:cut], parts[cut:cut + 1], parts[cut + 1:]) if piece]


def _join(pieces: list) -> Any:
    return {**pieces[0], "content": [p for piece in pieces for p in piece["content"]]}


_PARTS = ("thinking_blocks", "content")  # the first: LiteLLM


def message_turn(message: Any, destination: str) -> Turn:
    """A message, a system prompt or an item of a Responses API input."""
    message = to_plain(message)
    if isinstance(message, Mapping):  # SDK objects of an answer in a plain message
        message = {k: [to_plain(p) for p in v] if k in _PARTS and _walk.is_collection(v) else v
                   for k, v in message.items()}
    # A summary can stand in a user's message, but the model wrote it.
    answer = is_answer(message) or isinstance(message, Mapping) and _last_summary(message.get("content")) == 0
    lists = [k for k in _PARTS if answer and _walk.is_collection(message.get(k))]
    parts = [p for k in lists for p in message[k]]
    plain = {k: v for k, v in message.items() if k not in lists} if lists else message

    def redact(placeholders: Any, own: Own) -> Any:
        if not own:
            return redact_structure(message, destination, placeholders)
        rest = iter([without(p, own.get(i)) for i, p in enumerate(parts)])
        sent = redact_structure({k: [next(rest) for _ in v] if k in lists else v
                                 for k, v in message.items()}, destination, placeholders)
        n = 0
        for k in lists:
            sent[k] = [{**p, **own.get(n + i, {})} if n + i in own else p
                       for i, p in enumerate(sent[k])]
            n += len(sent[k])
        return sent

    closed = answer and any(results_alone(message.get(k)) for k in ("content", "tool_calls"))
    return Turn(plain if answer else _as_blocks(message), redact, parts, answer=answer, closed=closed,
                note=not isinstance(message, Mapping) or message.get("role") != "system",
                results=not answer and has_results(message), view=None if answer else _as_blocks)


def _as_blocks(message: Any) -> Any:
    """A text and a list with one text block are the same message. (To mark a
    message for the cache, an application has to send the second.)"""
    text = message.get("content") if isinstance(message, Mapping) else None
    return {**message, "content": [{"type": "text", "text": text}]} if isinstance(text, str) else message


def is_answer(message: Any) -> bool:
    if not isinstance(message, Mapping):
        return False
    role, kind = message.get("role"), message.get("type")
    if isinstance(role, str):
        return role in ANSWER_ROLES
    return isinstance(kind, str) and (kind == "reasoning" or kind.endswith("_call"))


def has_results(message: Any) -> bool:
    """Are there results of tools in it? They can come in several messages, and
    nothing can stand between them."""
    parts = get(message, "content")
    return get(message, "role") in ("tool", "function") or str(get(message, "type")).endswith("_output") or (
        _walk.is_collection(parts) and any(get(p, "type") == "tool_result" for p in parts))


def results_alone(parts: Any) -> bool:
    """Must the message after an answer with these parts hold tool results
    only? With a call from code that runs at the provider, or a call that the
    provider still works on, a text in it is refused."""
    parts = [p for p in parts if isinstance(p, Mapping)] if _walk.is_collection(parts) else []
    done = {p.get("tool_use_id") for p in parts}
    for p in parts:
        caller = p.get("caller")
        if isinstance(caller, Mapping) and caller.get("type") != "direct" and p.get("type") != "server_tool_use":
            return True
        if p.get("type") == "server_tool_use" and p.get("id") not in done:
            return True
    return False


# --- Signed answers ----------------------------------------------------------


_SIGNED = ("thinking", "redacted_thinking", "reasoning")


def signature_of(part: Any) -> str | None:
    """The provider's signature of a thinking block (a dict), or None."""
    if not isinstance(part, Mapping):
        return None
    kind = part.get("type")
    if kind == "reasoning" and isinstance(part.get("extras"), Mapping):  # LangChain's v1 format
        part = {"signature": part["extras"].get("signature")}
    elif kind not in ("thinking", "redacted_thinking"):
        return None
    value = part.get("data") if kind == "redacted_thinking" else part.get("signature")
    return value if isinstance(value, str) and value else None


def is_summary(part: Any) -> bool:
    """Is it a summary that stands in place of the messages before it? One
    without a text has failed: the provider ignores it."""
    return isinstance(part, Mapping) and part.get("type") == "compaction" and bool(
        part.get("content") or part.get("encrypted_content"))


def _last_summary(parts: Any) -> int | None:
    parts = parts if _walk.is_collection(parts) else ()
    return next((i for i in reversed(range(len(parts))) if is_summary(parts[i])), None)


def _mark(part: Any) -> Any:
    """What tells a signed part from all others: its signature. A summary
    without one: its text, as the application has it. None: no such part."""
    if is_summary(part):
        return part.get("signature") or part.get("encrypted_content") or ["compaction", part.get("content")]
    return signature_of(part)


def _start(summary: bytes) -> bytes:
    """``History._at`` behind a summary when nothing else is known: the same
    if the application leaves out the messages before it."""
    return _digest(["compaction", summary.hex()])


# What a model writes in a part of its answer.
_WRITTEN = ("text", "thinking", "reasoning", "signature", "data", "input", "args", "arguments",
            "partial_json", "content", "output", "citations", "extras")


def without(part: Any, fields: Mapping | None) -> Any:
    return {k: v for k, v in part.items() if k not in fields} if fields else part


def _written(part: Any) -> dict:
    if is_summary(part):  # it goes back as a whole
        return {k: v for k, v in part.items() if v is not None and k not in ("type", "cache_control")}
    return {k: part[k] for k in _WRITTEN if k in part} if isinstance(part, Mapping) else {}


# A part that goes back as the provider wrote it: a hash of the part as the
# application has it, and what the provider wrote (None: the same).
_Kept = tuple[bytes, "dict | None"]


def _size(kept: _Kept) -> int:
    return 100 + (len(json.dumps(kept[1], default=str)) if kept[1] else 0)


def _compare(wrote: Sequence[Any], gave: Sequence[Any]) -> list[_Kept]:
    out: list[_Kept] = []
    for was, now in zip(wrote, gave):
        out.append((_digest(_plain(now)), None if was == now else {"type": was.get("type"), **_written(was)}))
    return out


def _originals(parts: Sequence[Any], before: Sequence[_Kept], pmap: Any) -> dict[int, _Kept]:
    """Which parts of an answer go back as the provider wrote them, by position.

    Those are the parts up to a signed thinking block or a summary.
    ``before``: the ones that went back like this earlier. They still do when
    the app has left out the thinking block since then."""
    own: dict[int, _Kept] = {}
    start = 0
    for end, part in enumerate(parts, 1):
        mark = _mark(part)
        if mark is not None:
            key = _digest(mark)
            names = _NAMES.get(key) if pmap is not None else None
            _match(own, parts, range(start, end), _ANSWERS.get(key) or (), pmap,
                   names is not None and pmap.names().go_on_from(names))
            start = end
    left = list(before)
    for kept in own.values():
        if kept in left:
            left.remove(kept)
    _match(own, parts, [i for i in range(len(parts)) if i not in own], left, pmap)
    return own


def _match(own: dict[int, _Kept], parts: Sequence[Any], places: Iterable[int],
           kept: Sequence[_Kept], pmap: Any, same: bool = False) -> None:
    """``same``: the names still mean the values that they had."""
    at = 0
    for i in places if kept else ():
        digest = _digest(_plain(parts[i]))
        hit = next((k for k in range(at, len(kept)) if kept[k][0] == digest), None)
        if hit is None:
            continue
        at, fields = hit + 1, kept[hit][1]
        if fields is None or same or pmap is not None and _means(fields, digest, pmap):
            own[i] = kept[hit]


def _learn(turns: Iterable[Turn], pmap: Any) -> None:
    """What goes back as the model wrote it is not read. But a value can be
    there and nowhere else, and the model can name it again."""
    def texts(wrote: Any, gave: Any) -> None:
        if isinstance(wrote, str) and isinstance(gave, str):
            pmap.learn(wrote, gave)
        elif isinstance(wrote, Mapping) and isinstance(gave, Mapping):
            for k, v in wrote.items():
                texts(v, gave.get(k))
        elif _walk.is_collection(wrote) and _walk.is_collection(gave):
            for v, now in zip(wrote, gave):
                texts(v, now)

    for turn in turns:
        for i, (_, fields) in _originals(turn.parts, (), pmap).items():
            texts(fields, turn.parts[i])


def _means(fields: dict, digest: bytes, pmap: Any) -> bool:
    """Do the placeholders in it still stand for the values the app has?"""
    return digest == _digest(_plain(pmap.restore(fields))) or digest == _digest(_plain(
        pmap.restore_inplace(json.loads(json.dumps(fields, default=str)), json_content=True)))


def _plain(part: Any) -> Any:
    """What a part says, as data that can be compared."""
    if not isinstance(part, Mapping):
        return part
    return {"type": part.get("type"), **{
        k: _content(v, keep=k in ("input", "args")) for k, v in _written(part).items() if v is not None}}


# --- Conversations that the provider keeps -----------------------------------


def _field(request: Mapping, name: str) -> Any:
    value, extra = request.get(name), request.get("extra_body")
    return extra.get(name) if value is None and isinstance(extra, Mapping) else value


def _conversation_id(request: Mapping) -> Any:
    value = _field(request, "conversation")
    return value if isinstance(value, str) else get(value, "id")


def goes_on_from(provider: str, request: Mapping) -> str | None:
    """The id of the answer or conversation that a request goes on from, when
    the provider keeps the earlier messages. ``provider``: the format."""
    id_ = None
    if provider == "openai.conversations":
        id_ = request.get("conversation_id")
    elif provider == "anthropic":
        id_ = get(_field(request, "thread"), "previous_message_id")
    elif provider == "openai.responses":
        id_ = _field(request, "previous_response_id") or _conversation_id(request)
    return id_ if isinstance(id_, str) else None


def kept_as(provider: str, request: Mapping, answer: Any) -> list[Any]:
    """The ids under which the provider keeps the conversation with this
    answer, and the keys of what it encrypted in it for a later request."""
    if provider == "anthropic" and _field(request, "thread"):
        return [get(answer, "id")]
    if provider == "openai.conversations":
        return [request.get("conversation_id") or get(answer, "id")]
    if provider != "openai.responses":
        return []
    ids = [get(answer, "id"), _conversation_id(request)] if _field(request, "store") is not False else []
    return [*ids, *(_digest(text) for item in _list(get(answer, "output")) if (text := _sealed(item)))]


def _sealed(item: Any) -> str | None:
    """The text of an encrypted item (OpenAI): a summary, or reasoning."""
    text = get(item, "encrypted_content")
    return text if isinstance(text, str) and text else None


def _by_id(item: Any) -> str | None:
    """The id of an item of a Responses API input that stands for all that is
    in it: a reference, or reasoning (its text is not in the request)."""
    refers = get(item, "type") in ("item_reference", *_SIGNED) or (
        isinstance(item, Mapping) and not item.keys() - {"id", "type"})
    return id_ if refers and _is_id(id_ := get(item, "id")) else None


def _is_id(value: Any) -> bool:
    """Not just the name of a field: Pydantic AI has "reasoning_content" there."""
    return isinstance(value, str) and any(c.isdigit() for c in value)


def check_answer(pmap: Any, answer: Any, **options: Any) -> None:
    """``placeholders.check_output``. And remember the texts that still have a
    placeholder in them when the application gets them: it can send them again
    when another value would get that name."""
    found = ph.check_output(pmap, answer, **options)
    left = [*found["unknown"], *found["blocked"]]
    if not left or pmap.subject is not None:
        return
    pmap.reserve(left)
    for text in _texts(answer):
        if ph.PLACEHOLDER_RE.search(text):
            _keep_names(_digest(pmap.restore_text(text, spaced=options.get("spaced", True))), pmap)


def _texts(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping) or _walk.is_collection(value):
        for v in value.values() if isinstance(value, Mapping) else value:
            yield from _texts(v)


_warned: list[bool] = []


def _list(value: Any) -> list:
    return list(value) if _walk.is_collection(value) else []


def _earlier(provider: str, request: Mapping, seen: str | None) -> list[tuple[Any, str | None]]:
    """The answers that a request goes on from, the newest first: the key of
    each in ``_NAMES`` and ``_KEPT``, and an id or text if the model reads
    placeholders there that are not in the request."""
    after = goes_on_from(provider, request)
    found: list[tuple[Any, str | None]] = [(seen, None)] if seen else []
    if after is not None:
        found.append((after, after))
    if found:
        return found
    messages = [m for name in MESSAGE_FIELDS for m in _list(request.get(name))]
    for part in reversed([p for m in messages for p in (m, *(q for k in _PARTS for q in _list(get(m, k))))]):
        for k in ("text", "content", "arguments"):
            if isinstance(text := get(part, k), str) and ph.PLACEHOLDER_RE.search(text):
                found.append((_digest(text), None))
        sealed, summary = _sealed(part), get(part, "type") == "compaction"
        mark = _mark(to_plain(part)) if summary or get(part, "type") in _SIGNED else None
        if mark or sealed:
            found.append((_digest(mark or sealed), sealed if summary and provider == "openai.responses" else None))
            if summary and provider == "anthropic":
                break  # it stands in place of all that is before it
        elif provider == "openai.responses" and (id_ := _by_id(part)):
            found.append((id_, None if get(part, "type") in _SIGNED else id_))
    return found


def _number_after(key: Any, unseen: str) -> int:
    """New values are numbered from here when the numbers of the earlier ones
    are not known."""
    if key == unseen:
        # Only the provider has these messages. The id of a conversation is the
        # same when the next run starts over.
        return 100_000 + secrets.randbelow(800_000)
    # The request has all messages behind this summary. Every process has to
    # give them the same numbers: the model's encrypted items have them, too.
    digest = hashlib.sha256(unseen.encode("utf-8", "surrogatepass")).digest()
    return 100_000 + int.from_bytes(digest[:4], "big") % 800_000


def map_for(ward: Any, provider: str, request: Mapping, seen: str | None = None) -> Any:
    """The placeholder map for one request. ``seen``: see ``history_for``.

    The model can know placeholders of earlier requests: from its own thoughts,
    a summary, or messages that only the provider still has. A value gets the
    same one again, and no other value does. When this process does not know
    them (any more), new values get other numbers."""
    pmap = ward.llm_placeholder_map()
    if pmap is None or pmap.subject is not None:  # a vault knows all of them
        return pmap
    names, new, values = [], None, None
    for key, unseen in _earlier(provider, request, seen):
        kept, known = _KEPT.get(key), _NAMES.get(key)
        if values is None and kept is not None and len(kept.pmap) >= kept.size:
            values = kept
        if known is not None:
            names.append(known)
        elif unseen is not None and not (names or values or new):  # newer than all that is known here
            new = key, unseen
        if kept is not None and unseen is not None and values is None and not _warned:
            _warned.append(True)
            log.warning("taintward: a conversation goes on from an earlier run, and the values of that run are "
                        "gone. Its placeholders stay in the answers. "
                        "Use taintward.init(placeholder_vault=...) and run(conversation_id=...) to keep them")
    if values is not None and (values.size or values.pmap.first):
        pmap = values.pmap
    if new and len(pmap) or not pmap.go_on_from(names):  # the names of other calls in this run
        pmap = ward.new_placeholder_map()
        pmap.go_on_from(names)
    if new:
        pmap.start_after(_number_after(*new))
    return pmap


def history_for(ward: Any, model: Any, *, to: str, settings: Mapping[str, Any], parts: Iterable[Any] = (),
                seen: str | None = None, steady: bool | None = None, counts: bool = False,
                cut: bool = False) -> History:
    """The history for a request of a framework that has a format of its own
    for messages. ``settings``: the fields that it sends next to them, with
    the names of the provider. ``parts``: what the messages consist of.
    ``seen``: the id of an answer in the messages, if the framework can send
    that in place of the messages up to it."""
    steady = is_claude(model) if steady is None else steady
    provider, parts = "anthropic" if steady else "openai.responses", list(parts)
    request = {**settings, "input": parts, "messages": [{"content": parts}]}
    history = History(map_for(ward, provider, request, seen), to=to, steady=steady,
                      after=goes_on_from(provider, request), keeps_system=bool(steady), counts=counts, cut=cut)
    history._asked = provider, request
    return history


def response_id(raw: Any) -> str | None:
    """The id of an answer of OpenAI's Responses API, or of one in an event of
    its stream. None for an answer in another format."""
    raw = get(raw, "response") or raw
    return get(raw, "id") if get(raw, "object") == "response" else None


# --- Memory of this process --------------------------------------------------


class _Memory:
    """A dict that forgets what was not used for the longest time."""

    def __init__(self, most: int) -> None:
        self._most = most
        self._size = 0
        self._items: OrderedDict[bytes | str, tuple[Any, int]] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: bytes | str) -> Any:
        with self._lock:
            hit = self._items.get(key)
            if hit is None:
                return None
            self._items.move_to_end(key)
            return hit[0]

    def put(self, key: bytes | str, value: Any, size: int) -> None:
        with self._lock:
            old = self._items.pop(key, None)
            self._size += size - (old[1] if old else 0)
            self._items[key] = (value, size)
            while self._size > self._most and self._items:
                self._size -= self._items.popitem(last=False)[1][1]


_SENT = _Memory(20_000_000)  # about bytes, for 50,000 messages
_ANSWERS = _Memory(10_000_000)
_KEPT = _Memory(50_000_000)  # the only one with real values
_NAMES = _Memory(20_000_000)
_KEY = os.urandom(32)


@dataclass
class _Sent:
    """How a message was sent."""

    names: tuple[str, ...] = ()  # its placeholders
    digest: bytes = b""
    own: list[_Kept] = field(default_factory=list)  # parts that went back as the model wrote them
    line: tuple[str, ...] = ()  # the names in the line behind it, if it is there


def _keep_sent(key: bytes, sent: _Sent) -> None:
    _SENT.put(key, sent, 400 + 60 * (len(sent.names) + len(sent.line)) + sum(map(_size, sent.own)))


def _keep_names(key: Any, pmap: Any) -> None:
    names = pmap.names()
    _NAMES.put(key, names, names.weight)


def _digest(value: Any, before: bytes = b"") -> bytes:
    """A hash of plain data. The key is random, so nobody can find a short
    value again from its hash."""
    try:
        text = json.dumps(_content(value), sort_keys=True, default=str)
    except (RecursionError, TypeError, ValueError):
        return os.urandom(16)  # equal to nothing
    return hashlib.blake2b(before + text.encode(), digest_size=16, key=_KEY).digest()


_FIELD = re.compile(r"[a-z][A-Za-z0-9_]*")


def _content(value: Any, *, keep: bool = False) -> Any:
    """``value`` without what is no change to a message: cache markers, empty
    fields that a stored copy of an SDK object leaves out, and thinking blocks
    (an app can leave them out later). ``keep``: the arguments of a tool call,
    where all of that is data. (A key that is no name of a field is data, too:
    it can be a private value.)"""
    if isinstance(value, Mapping):
        return {str(k): _content(v, keep=keep or k in ("input", "args")) for k, v in value.items()
                if keep or k != "cache_control" and not (v is None and _FIELD.fullmatch(str(k)))}
    if _walk.is_collection(value):
        return [_content(v, keep=keep) for v in value if keep or signature_of(v) is None]
    return value
