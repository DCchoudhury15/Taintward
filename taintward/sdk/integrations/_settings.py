"""The fields of a request that stand next to its messages.

A client gets them as arguments. The model objects of a framework also take
them from their own settings: a system prompt (``instructions``), metadata, the
id of the end user. They put them into the request behind the gate, so
``Settings`` finds them before."""

from __future__ import annotations

import re
from typing import Any, Collection, Iterator, Mapping

from taintward.sdk import _walk
from taintward.sdk import instrumentation as instr
from taintward.sdk.destinations import DEST_LLM
from taintward.sdk.integrations._payload import redact_structure, to_plain
from taintward.sdk.redact import redact_payload

# The start of the conversation.
SYSTEM_FIELDS = frozenset({"system", "instructions", "systemInstruction", "system_instruction", "system_prompt"})
MESSAGE_FIELDS = frozenset({"messages", "input", "contents", "items"})
# The application's own data as a whole: no key in them is a protocol key
# ({"name": ..., "id": ...} is a customer record).
_DATA_FIELDS = frozenset({"metadata", "call_metadata", "request_metadata", "labels", "prompt_variables"})
# Only the instructions in them are text for a model.
_SUMMARY_FIELDS = frozenset({"compaction", "context_management"})
_TEXTS = SYSTEM_FIELDS | MESSAGE_FIELDS | _DATA_FIELDS | _SUMMARY_FIELDS | {
    "prompt", "prediction", "user", "safety_identifier", "prompt_cache_key"}
# Settings of a framework with fields of a request in them.
_GROUPS = frozenset({
    "extra_body", "model_kwargs", "additional_kwargs", "additional_params", "additional_args",
    "extra_request_args", "generation_config",
    "additional_model_request_fields", "additional_model_requests_fields"})
_IDS = frozenset({"store", "previous_response_id", "conversation", "conversation_id"})
_PREFIX = re.compile(r"^_?(?:(?:openai|anthropic|google|bedrock|mistral|groq|cohere|openrouter|xai)_)?")


def kind(name: Any) -> str:
    """The provider's name of a field: "user" for "openai_user" or
    "extra_body.user" (see ``Settings``)."""
    return _PREFIX.sub("", str(name).rsplit(".", 1)[-1])


def redact_field(name: str, value: Any, destination: str, placeholders: Any = None) -> Any:
    """One field of a request that is no part of the conversation."""
    if kind(name) in _DATA_FIELDS and isinstance(value, Mapping):
        return redact_payload(value, destination, placeholders=placeholders)
    if kind(name) in _SUMMARY_FIELDS:
        return _redact_instructions(to_plain(value), destination, placeholders)
    return redact_structure(value, destination, placeholders)


def _redact_instructions(value: Any, destination: str, placeholders: Any) -> Any:
    if isinstance(value, Mapping):
        return {k: redact_payload(v, destination, placeholders=placeholders) if k == "instructions"
                else _redact_instructions(v, destination, placeholders) for k, v in value.items()}
    if _walk.is_collection(value):
        return [_redact_instructions(to_plain(v), destination, placeholders) for v in value]
    return value


def _fields(settings: Mapping, names: Collection[str], path: str = "") -> Iterator[tuple[str, Any]]:
    """The settings with these names, also the ones in a group, each with its
    path ("extra_body.user")."""
    for name, value in settings.items():
        if value is None:
            continue
        if kind(name) in _GROUPS and isinstance(value, Mapping):
            yield from _fields(value, names, f"{path}{name}.")
        elif kind(name) in names:
            yield f"{path}{name}", value


def _put(settings: Mapping, path: str, value: Any) -> dict:
    name, _, rest = path.partition(".")
    return {**settings, name: _put(settings[name], rest, value) if rest else value}


class Settings:
    """Those of one request: of the model object ``llm``, and ``kwargs``, the
    arguments of the call. ``but``: names that mean something else there.

    ``texts`` has the ones with text, for the gate. ``apply`` puts what the gate
    made of them into place: ``llm`` and ``kwargs`` are then what to use."""

    def __init__(self, llm: Any, kwargs: Mapping[str, Any], but: Collection[str] = ()) -> None:
        self.llm, self.kwargs = llm, dict(kwargs)
        self._llm = llm
        own = {**getattr(llm, "__dict__", {}), **(getattr(llm, "__pydantic_private__", None) or {})}
        self._own = {k: v for k, v in own.items() if k not in but and isinstance(v, (str, bool, list, tuple, Mapping))}
        self.texts = {k: v for k, v in (*_fields(self._own, _TEXTS, "model."),
                                        *_fields(self.kwargs, _TEXTS)) if v}

    def fields(self) -> dict:
        """All that a request can have, with the provider's names."""
        names = _TEXTS | _IDS
        return {kind(k): v for k, v in (*_fields(self._own, names), *_fields(self.kwargs, names))}

    def prepare(self, placeholders: Any) -> None:
        """For a method that can read them before it makes the messages. What
        only a message gives away comes later, with ``apply``."""
        if self.texts and not instr.DRY_RUN:
            self._copy()
            self.apply({k: redact_field(k, v, DEST_LLM, placeholders) for k, v in self.texts.items()})

    def _copy(self) -> None:
        if self.llm is self._llm and any(k.startswith("model.") for k in self.texts):
            self.llm = variant(self._llm)

    def apply(self, sent: Mapping[str, Any]) -> None:
        """``sent``: what the gate gives out for ``texts`` (and for other fields)."""
        own, given = self._own, self.kwargs
        for path, value in self.texts.items():
            if sent[path] == value:
                continue
            if path.startswith("model."):
                own = _put(own, path.removeprefix("model."), sent[path])
            else:
                given = _put(given, path, sent[path])
        self.kwargs.update(given)
        if own is not self._own:
            self._copy()
            for name in {path.split(".")[1] for path in self.texts if path.startswith("model.")}:
                _set(self.llm, name, own[name])


def variant(llm: Any, **settings: Any) -> Any:
    """A copy of a model object for one request, with other settings. What the
    framework keeps in it for the next request (the id of the last answer, a
    count of tokens) goes to both."""
    new = object.__new__(type(llm))
    object.__setattr__(new, "__dict__", dict(vars(llm)))
    for slot in ("__pydantic_fields_set__", "__pydantic_extra__", "__pydantic_private__"):
        if hasattr(llm, slot):
            object.__setattr__(new, slot, getattr(llm, slot))
    for name, value in settings.items():
        _set(new, name, value)
    return new


def _set(llm: Any, name: str, value: Any) -> None:
    private = getattr(llm, "__pydantic_private__", None)
    if private is not None and name in private:
        object.__setattr__(llm, "__pydantic_private__", {**private, name: value})
    else:
        vars(llm)[name] = value
