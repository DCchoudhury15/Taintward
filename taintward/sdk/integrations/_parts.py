"""The typed message objects of a framework: Pydantic AI parts, LlamaIndex
blocks, Google ADK parts.

They are read field by field. A field is user data unless the adapter lists it
(ids, names, addresses, what the provider signed). So a kind of part, or a
field, that a newer version of the framework adds is redacted from the start
and does not go out unread."""

from __future__ import annotations

import base64
import binascii
import codecs
import dataclasses
import enum
import re
from typing import Any, Callable

# The function that reads one value: (field name, value) -> new value.
Fn = Callable[[str, Any], Any]

_TEXT_FILES = frozenset({
    "application/json", "application/jsonl", "application/x-ndjson", "application/xml",
    "application/yaml", "application/x-yaml", "application/toml", "application/csv",
    "application/sql", "application/javascript", "application/x-javascript",
    "application/typescript", "application/x-sh", "application/x-python",
})


def is_text_file(mime: Any) -> bool:
    """Whether a file of this media type is text (``text/csv``, JSON, ...)."""
    kind = str(mime or "").partition(";")[0].strip().lower()
    return (kind.startswith("text/") or kind in _TEXT_FILES
            or kind.endswith(("+json", "+xml", "+yaml")))


def map_text_file(data: bytes, fn: Callable[[str], str]) -> bytes:
    """``fn`` on the text of a text file. What is not UTF-8 is read as UTF-16
    if it starts with that mark, else as Latin-1, which takes every byte."""
    marked = data[:2] in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
    for encoding in ("utf-8", *(("utf-16",) if marked else ()), "latin-1"):
        try:
            text = data.decode(encoding)
        except UnicodeDecodeError:
            continue
        new = fn(text)
        if new == text:
            return data
        try:
            return new.encode(encoding)
        except UnicodeEncodeError:  # a restored value that Latin-1 cannot hold
            return new.encode("utf-8")
    return data  # pragma: no cover - Latin-1 always decodes


_BASE64 = re.compile(r"[A-Za-z0-9+/\r\n]*={0,2}\s*")


def _is_utf8(data: bytes) -> bool:
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def map_base64(data: str, fn: Callable[[str], str]) -> str:
    """``map_text_file`` for a file given as base64. What is not base64, or
    is not text when decoded, is read as the text itself."""
    if _BASE64.fullmatch(data):
        text = "".join(data.split()).rstrip("=")
        try:
            raw = base64.b64decode(text + "=" * (-len(text) % 4))
        except (binascii.Error, ValueError):
            return fn(data)
        new = map_text_file(raw, fn)
        if new != raw:
            return base64.b64encode(new).decode("ascii")
        if _is_utf8(raw):
            return data
    return fn(data)


@dataclasses.dataclass(frozen=True)
class Reader:
    """How the message objects of one framework are read.

    own: where its classes live (module prefixes). Any other object in a
        message is the application's and is read as a whole.
    keep: the fields that are not user data.
    mime: the field that holds the media type of a file in ``data``.
    base64: ``data`` is base64 text in bytes."""

    own: tuple[str, ...]
    keep: frozenset[str]
    mime: str
    base64: bool = False

    def is_own(self, obj: Any) -> bool:
        return (not isinstance(obj, (type, enum.Enum))
                and (dataclasses.is_dataclass(obj) or hasattr(type(obj), "model_fields"))
                and any(c.__module__.startswith(self.own) for c in type(obj).__mro__))

    def map(self, obj: Any, fn: Fn) -> Any:
        """A copy of ``obj`` with ``fn`` on every value in it that can be user
        data, or ``obj`` itself when nothing changed."""
        names = ([f.name for f in dataclasses.fields(obj)] if dataclasses.is_dataclass(obj)
                 else list(type(obj).model_fields))
        changes = {}
        for name in names:
            old = getattr(obj, name)
            if name == "data" and is_text_file(getattr(obj, self.mime, None)):
                new = self._file(old, lambda text: fn("data", text))
            elif name in self.keep:
                continue
            else:
                new = self._value(name, old, fn)
            if new is not old:
                changes[name] = new
        if not changes:
            return obj
        copy = getattr(obj, "model_copy", None)
        return copy(update=changes) if callable(copy) else dataclasses.replace(obj, **changes)

    def _file(self, data: Any, fn: Callable[[str], str]) -> Any:
        if not isinstance(data, bytes):
            return data
        if self.base64:
            text = data.decode("latin-1")
            new = map_base64(text, fn)
            return data if new == text else new.encode("ascii")
        return map_text_file(data, fn)

    def _value(self, name: str, value: Any, fn: Fn) -> Any:
        if value is None or isinstance(value, (bool, enum.Enum)):
            return value
        if self.is_own(value):
            return self.map(value, fn)
        if isinstance(value, (list, tuple)) and any(self.is_own(v) for v in value):
            new = [self._value(name, v, fn) for v in value]
            return value if all(a is b for a, b in zip(new, value)) else type(value)(new)
        return fn(name, value)

    def items(self, obj: Any) -> list[tuple[str, Any]]:
        """Every value in ``obj`` that can be user data, with its field name."""
        out: list[tuple[str, Any]] = []

        def take(name: str, value: Any) -> Any:
            out.append((name, value))
            return value

        self.map(obj, take)
        return out

    def values(self, obj: Any) -> list:
        return [value for _, value in self.items(obj)]


__all__ = ["Reader", "is_text_file", "map_base64", "map_text_file"]
