"""Small helpers shared by the payload walkers (detect, mask, redact).

They answer two questions the same way everywhere: which values are
containers to walk into, and how to build a container of the same type
again from new items. A generator can be read only once, so its items are
read before anything looks at them (``read_items``).
"""

from __future__ import annotations

import copy
import itertools
from collections.abc import (
    Generator,
    Iterable,
    Iterator,
    Mapping,
    MappingView,
    Sequence,
    Set,
    ValuesView,
)
from typing import Any, TypeGuard

# Never walked into: text and binary values are leaves, and a range is a
# leaf too (walking a large range item by item would be slow for no gain).
_LEAF_SEQUENCES = (str, bytes, bytearray, memoryview, range)


def is_mapping(value: Any) -> bool:
    return isinstance(value, Mapping)


def is_collection(value: Any) -> TypeGuard[Iterable[Any]]:
    """A list, tuple (including namedtuples), set, frozenset, a view of a
    dict or other Sequence / Set that should be walked item by item."""
    if isinstance(value, (list, tuple, set, frozenset)):
        return True
    if isinstance(value, _LEAF_SEQUENCES):
        return False
    return isinstance(value, (Sequence, Set, ValuesView))


def utf8(text: str) -> str:
    """``text`` with half an emoji (a lone surrogate, left when a program cut
    the text in the middle of one) as U+FFFD. It has no UTF-8 form, and the
    span exporter leaves out an attribute that holds one."""
    try:
        text.encode()
    except UnicodeEncodeError:
        return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
    return text


def texts(value: Any) -> Iterator[str]:
    """The texts and numbers in plain data, in no special order."""
    todo = [value]
    while todo:
        value = todo.pop()
        if is_mapping(value):
            todo += [*value, *value.values()]
        elif is_collection(value):
            todo += value
        elif isinstance(value, (str, int, float)) and not isinstance(value, bool):
            yield str(value)


def is_scalar_leaf(value: Any) -> bool:
    """None and booleans are never sensitive and are kept as they are."""
    return value is None or isinstance(value, bool)


def rebuild_collection(value: Any, items: list) -> Any:
    """A container of the same type as ``value`` holding ``items``.

    namedtuples are rebuilt with ``t(*items)``. Types that cannot be built
    from a list fall back to a plain list, tuple, set or frozenset.
    """
    t = type(value)
    if t is list or isinstance(value, MappingView):  # a view has an order, also of keys
        return items
    if t is tuple:
        return tuple(items)
    if isinstance(value, tuple) and hasattr(value, "_fields"):
        try:
            return t(*items)
        except Exception:
            return tuple(items)
    try:
        return t(items)
    except Exception:
        pass
    if isinstance(value, tuple):
        return tuple(items)
    if isinstance(value, frozenset):
        return frozenset(items)
    if isinstance(value, Set):
        return set(items)
    return list(items)


class Items(list):
    """The items of an iterator, see ``read_items``."""


# Iterators of Python that never end.
_ENDLESS = (itertools.count, itertools.cycle, itertools.repeat)


def _reads_once(value: Any) -> bool:
    """A generator, or an iterator of Python itself (``map``, ``zip``,
    ``iter(...)``). Not a file, a stream or a database cursor: the code that
    gets one can need more of it than its items."""
    return isinstance(value, Generator) or (
        isinstance(value, Iterator) and type(value).__module__ in ("builtins", "itertools")
        and not isinstance(value, _ENDLESS))


def _is_list_like(value: Any) -> bool:
    """Any other object to read item by item: not a file, and not a model
    object (pydantic's can be iterated, too)."""
    return isinstance(value, Iterable) and not isinstance(value, (type, *_LEAF_SEQUENCES, *_ENDLESS)) and not any(
        hasattr(value, name) for name in ("read", "model_dump", "__fspath__"))


def read_items(value: Any, *, every: bool = False) -> Any:
    """``value`` with the items of each generator in it as a list. They can
    be read only once, so this comes before anything that looks at them.
    ``value`` itself when there is none. ``every``: the LLM SDKs make a list of
    any iterable, so do the same."""
    t = type(value)
    if t is str or t is int or value is None:
        return value
    if isinstance(value, Mapping):
        new = {k: item for k, v in value.items() if (item := read_items(v, every=every)) is not v}
        return rebuild_mapping(value, [(k, new.get(k, v)) for k, v in value.items()]) if new else value
    if is_collection(value):
        old = list(value)
        items = [read_items(v, every=every) for v in old]
        if every and not isinstance(value, (list, tuple)):
            return items
        return rebuild_collection(value, items) if any(a is not b for a, b in zip(items, old)) else value
    if _reads_once(value) or every and _is_list_like(value):
        return Items(read_items(v, every=every) for v in value)
    return value


def give_items(value: Any) -> Any:
    """``value`` with an iterator again for each one that was read."""
    if isinstance(value, Mapping):
        return rebuild_mapping(value, [(k, give_items(v)) for k, v in value.items()])
    if is_collection(value):
        items = [give_items(v) for v in value]
        return iter(items) if isinstance(value, Items) else rebuild_collection(value, items)
    return value


def rebuild_mapping(value: Any, pairs: Iterable[tuple[Any, Any]]) -> Any:
    """A mapping like ``value`` holding ``pairs``.

    ``dict`` subclasses (OrderedDict, defaultdict, Counter, ...) keep their
    type and settings (for example the defaultdict factory). Any other
    Mapping becomes a plain dict.
    """
    pairs = list(pairs)
    if type(value) is dict or not isinstance(value, dict):
        return dict(pairs)
    try:
        new = copy.copy(value)
        new.clear()
        new.update(pairs)
        return new
    except Exception:
        return dict(pairs)


def unique_keys(items: Iterable[tuple[Any, Any, Any]]) -> list[tuple[Any, Any]]:
    """Resolve ``(old_key, new_key, value)`` triples into ``(key, value)``
    pairs with unique keys.

    Keys that did not change keep their name. A changed (redacted) key that
    clashes with another key gets a numeric suffix: ``[PII]``, ``[PII]_2``,
    ``[PII]_3``. Only changed keys are renamed, so a key the caller can see
    in the input is never renamed.
    """
    items = list(items)
    if all(new is old for old, new, _ in items):  # nothing renamed: the usual case
        return [(old, value) for old, _, value in items]
    used: set = set()
    for old, new, _ in items:
        if new == old:
            used.add(new)
    out: list[tuple[Any, Any]] = []
    for old, new, value in items:
        if new != old:
            if new in used:
                n = 2
                while f"{new}_{n}" in used:
                    n += 1
                new = f"{new}_{n}"
            used.add(new)
        out.append((new, value))
    return out


def at_least(value: Any, limit: int) -> bool:
    """True when the strings in ``value`` (dict keys included) add up to
    ``limit`` characters or more. Stops as soon as they do, so a small
    payload costs a few microseconds and a huge one at most ``limit``
    steps. Containers count as 1 and other leaves as 8.
    """
    total = 0
    stack = [value]
    while stack:
        v = stack.pop()
        t = type(v)
        # Every step counts at least 1, so a list that holds itself ends too.
        if t is str:
            total += len(v) or 1
        elif t is dict:
            stack.extend(v.values())
            stack.extend(v.keys())
            total += 1
        elif t is list or t is tuple:
            stack.extend(v)
            total += 1
        elif isinstance(v, Mapping):
            stack.extend(v.values())
            stack.extend(v.keys())
            total += 1
        elif isinstance(v, (list, tuple, set, frozenset)):
            stack.extend(v)
            total += 1
        elif isinstance(v, str):
            total += len(v) or 1
        else:
            total += 8
        if total >= limit:
            return True
    return False
