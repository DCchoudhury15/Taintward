# Taint and runs

!!! abstract "In short"

    Detection asks: "is there sensitive data in **this** value?" Taint asks:
    "has this chain of calls touched sensitive data **at any point**?"
    Taintward needs both, because a model can rewrite data so much that
    detection no longer finds it. A small label (the taint) travels with the
    request and never shrinks during a run.

## Why detection alone is not enough

An agent reads a customer record with an SSN. A model then summarizes the
record. The summary may not contain the SSN any more, but it still came from
the record. If the agent now posts the summary to a third party, detection
alone sees clean text. Taint still knows where the text came from.

```mermaid
flowchart LR
    A["query_db<br/>returns an SSN"]:::internal -->|"label: pii"| B["ask_llm<br/>summarizes it"]:::llm
    B -->|"label: pii"| C["post_to_crm<br/>gets the summary,<br/>no SSN visible"]:::external
    C --> V["flagged:<br/>the label<br/>still says pii"]:::bad
    classDef internal fill:#10261d,stroke:#4aa884,color:#ece6d6
    classDef llm fill:#1c1a2c,stroke:#9a8ed0,color:#ece6d6
    classDef external fill:#2a1218,stroke:#c9506a,color:#ece6d6
    classDef bad fill:#c9506a,stroke:#c9506a,color:#0a0e0d
```

## Two layers

<div class="tw-steps" markdown>

1. **Field level: detection.** Every tool input and output is scanned with
   Presidio and secret patterns (accuracy is on the
   [Detection benchmark](../benchmark.md)). A hit adds a class to the call's
   label: `pii` or `secret`.

2. **Chain level: baggage.** Once a call is tainted, a small label travels in
   OpenTelemetry baggage to every later call in the same trace. Baggage is a
   set of key-value pairs that OpenTelemetry passes along from one call to
   the next. The label holds:

    | key | example | meaning |
    |---|---|---|
    | `taint.id` | `7f3c...` | a random id |
    | `taint.classes` | `pii,secret` | which kinds of data were seen |
    | `taint.level` | `low`, `medium`, `high` | how sensitive |
    | `taint.source` | a span id | the span that first found the data |

    It never holds the value.

</div>

A call is **sensitive** when either layer says so. That is what
`taintward.sensitive=true` on a span means.

## Taint only grows

Taint is never removed because a later value looks clean. After the agent has
read one SSN, every later call in that run to an `external`, `llm` or `log`
destination is a violation, even if its arguments look clean.

This is on purpose. It can flag a call that was in fact harmless, but it does
not miss rewritten data. What it changes depends on the mode:

- in the SDK and in the gateway's `redact` mode, arguments are still redacted
  value by value, so this flags more than it changes;
- in the gateway's `block` mode, the call is blocked.

## Runs

A **run** is one task of your agent: one user request, or one job. In the SDK:

```python
with tw.run("support-bot.run"):
    agent.invoke(...)
```

`run()` does four things:

- it opens one root span, so the whole task is one trace;
- it starts with a clean label, so one user's data does not taint the next
  user's run;
- it keeps the label visible across the threads and asyncio tasks that
  frameworks use to run tools (the label lives in context variables, so runs
  that happen at the same time do not mix, and nested runs work);
- it holds one placeholder map for the model (see
  [Placeholders, tokens and masks](redaction.md)).

!!! warning "Always use a run"

    Without `run()`, redaction still works, because it is based on what is
    found in each input. But the label can be lost between tools, so a later
    call that carries rewritten data may not be flagged.

Lower level code can use `taintward.sdk.instrumentation.begin_run()` and
`end_run()` instead of the `with` block.

## Sessions in the gateway

The MCP gateway has no run object. It uses the MCP session instead: once any
argument or result in a session was sensitive, every later call in that
session is tainted.

- Over stdio, one gateway process is one session.
- Over HTTP, each `Mcp-Session-Id` is one session. The label is kept in a
  session store: memory, or Redis when you run several replicas. Only the set
  of class names and a random id are stored, never values.

## Nested tools

A wrapped tool that calls another wrapped tool takes on the inner call's
label. If the inner tool returns an SSN and the outer one returns a clean
summary, the next external call is still a violation.

## Fan-out and fan-in

Sometimes work splits and joins again, for example when several retrievals
feed one answer. The SDK can add OpenTelemetry span links between those calls,
so you can still see where data came from.

With `@instrument_tool`, pass `taintward_links=[span_context, ...]` when you
call the tool. The wrapper takes this argument for itself and does not pass it
to the tool.
