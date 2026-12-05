# How Taintward works

!!! abstract "In short"

    You tell Taintward where each tool sends its data (the **destination**).
    On every call it finds sensitive values, replaces them with a safe form
    that fits that destination, and writes down what it did. A label that
    travels with the request remembers that sensitive data was seen, even
    after a model rewrites it. The rest of this section explains each part
    in plain words.

## One request, from start to end

A user asks a support agent: "Email Alice Lee about her refund." The agent
uses the SDK with `lookup_customer` set to `internal` and `send_email` set to
`external`. Here is what happens.

```mermaid
%%{init: {"sequence": {"mirrorActors": false, "actorMargin": 24, "width": 110, "messageFontSize": 17, "actorFontSize": 16, "boxMargin": 6}}}%%
sequenceDiagram
    autonumber
    participant U as User
    participant A as Agent + Taintward
    participant L as LLM
    participant D as Database
    participant E as Email API
    U->>A: Email Alice Lee about her refund
    A->>L: Email #lt;PERSON_1#gt; about her refund
    L-->>A: call lookup_customer(#lt;PERSON_1#gt;)
    A->>D: lookup_customer("c4lcr x7r")
    D-->>A: record with SSN and email
    A->>L: the record, with #lt;SSN_1#gt; #lt;EMAIL_1#gt;
    L-->>A: call send_email(to, body)
    A->>E: to: real address, body: [PII]
    A-->>U: answer with real values
```

<div class="tw-steps" markdown>

1. The request comes in. Taintward finds the name `Alice Lee`. From now on
   this run is marked as holding `pii`.
2. The model gets a placeholder, `<PERSON_1>`, never the name.
3. The model asks to look the customer up. It can only refer to the person
   as `<PERSON_1>`.
4. `lookup_customer` is `internal`, so it gets a reversible token of the name
   instead of a placeholder.
5. The record comes back with an SSN and an email address. Taintward finds
   both.
6. The model sees the record as `<SSN_1>` and `<EMAIL_1>`.
7. The model asks to send the email.
8. `send_email` is `external`. Its `to` argument is on the tool's allow list,
   so the real address passes. Personal data in the body becomes `[PII]`.
9. The final answer has its placeholders swapped back, so the user reads
   real names.

</div>

Every call above is also written as a span, with values already masked. If a
[policy collector](../guides/collector.md) is in place, it checks each span
again, marks violations and removes any raw value that is still there.

## The five ideas

<div class="grid cards" markdown>

-   **[Destinations](destinations.md)**

    ---

    Every tool is labelled with where its data goes: `internal`, `llm`,
    `external`, `log` or `rag`. The label decides what the tool may receive.
    A tool you did not label counts as `external`.

-   **[Taint and runs](taint-and-runs.md)**

    ---

    Once a run touches sensitive data, every later call in that run is marked
    as sensitive too. This catches data that a model has rewritten so much
    that detection alone would miss it.

-   **[Placeholders, tokens and masks](redaction.md)**

    ---

    The three safe forms of a value: a reversible **token** for your own
    systems, a numbered **placeholder** for the model, a one-way **mask** for
    everything else.

-   **[Policy](policy.md)**

    ---

    A short Rego file says what counts as a violation. The SDK, the MCP
    gateway and the collector all apply the same rules.

-   **[Evidence](evidence.md)**

    ---

    Spans for every call, a tamper-evident log of violations, and a report
    that says whether any raw value got out.

</div>

## What each destination gets

<div class="tw-legend" markdown>
<div class="internal" markdown>
**internal**

Your own systems. Reversible token: `281-06-6172`
</div>
<div class="llm" markdown>
**llm**

The model provider. Placeholder: `#lt;SSN_1#gt;`
</div>
<div class="external" markdown>
**external**

Third parties. One-way mask: `[PII]`
</div>
<div class="log" markdown>
**log**

Logs, spans, files. One-way mask: `[PII]`
</div>
<div class="rag" markdown>
**rag**

Vector stores. One-way mask: `[PII]`
</div>
</div>

These colours are used in every diagram on this site.

## Words used on these pages

| word | meaning |
|---|---|
| **tool call** | your agent running one function, such as `send_email`, often because the model asked for it |
| **span** | one OpenTelemetry record of one call: its name, timing and attributes |
| **trace** | all the spans of one request, linked together |
| **run** | one task of your agent (one user request, one job). In the SDK it is `with tw.run(...)` |
| **sensitive** | the call's input or output held personal data or a secret, or an earlier call in the run did |
| **violation** | sensitive data going to a destination the policy does not allow |
| **redact** | replace a sensitive value with a token, placeholder or mask |

More words are in the [Glossary](../reference/glossary.md). Short terms such as
PII, MCP and OTLP show their meaning when you hover over them.
