# Destinations

!!! abstract "In short"

    Every tool call and model call has a **destination**: the kind of place
    its input goes. The destination decides what form a sensitive value takes
    before it is sent. It is the one thing you set for each tool. A tool you
    did not set is treated as `external`, the strictest choice.

## The five destinations

| destination | what it is | a sensitive value becomes |
|---|---|---|
| <span class="tw-dest internal">internal</span> | a system you control and trust with the data, such as your database or an internal cache | a reversible token with the same shape (FF1) |
| <span class="tw-dest llm">llm</span> | a model provider | a placeholder such as `<PERSON_1>` (SDK adapters), or a mask |
| <span class="tw-dest external">external</span> | a third party API, an email, a webhook, anything outside | a one-way mask: `[PII]`, `[SECRET]` |
| <span class="tw-dest log">log</span> | a log line, a span, a file | a one-way mask |
| <span class="tw-dest rag">rag</span> | a vector store or search index | a one-way mask (embeddings can be turned back into text, so this counts as leaving) |

Each form is explained on [Placeholders, tokens and masks](redaction.md).

## How Taintward picks one

```mermaid
flowchart TD
    A["A tool is called"]:::plain --> B{"Is the tool<br/>in your map?"}:::plain
    B -->|no| X["external"]:::external
    B -->|yes| C{"Its destination"}:::plain
    C --> I["internal<br/>reversible token"]:::internal
    C --> L["llm<br/>placeholder"]:::llm
    C --> E["external<br/>one-way mask"]:::external
    C --> G["log<br/>one-way mask"]:::log
    C --> R["rag<br/>one-way mask"]:::rag
    X --> E
    classDef internal fill:#10261d,stroke:#4aa884,color:#ece6d6
    classDef llm fill:#1c1a2c,stroke:#9a8ed0,color:#ece6d6
    classDef external fill:#2a1218,stroke:#c9506a,color:#ece6d6
    classDef log fill:#2a2212,stroke:#c9a55f,color:#ece6d6
    classDef rag fill:#122230,stroke:#6a9cc0,color:#ece6d6
    classDef plain fill:#16211d,stroke:#2c3d36,color:#ece6d6
```

Arguments on the tool's [allow list](#allow-lists) skip this and pass as they
are.

## Why the default is `external`

A tool that is not in your map may send data anywhere. So it gets masks, and
its span is flagged when the run has touched sensitive data. Marking a tool
`internal` is a choice you make on purpose: you trust it with reversible
tokens.

The two possible mistakes are not equally bad:

- if you forget to list a trusted tool, it sees `[PII]` and works less well;
- if the default were `internal`, a forgotten tool would get data it should
  not have.

You can change the default with `init(..., default_destination=...)` in the
SDK, or `defaults.destination` in the gateway config. There is rarely a good
reason to.

## Jurisdiction

A destination can also have a **jurisdiction**: a short, lower case code for
the country or region the data goes to, such as `us` or `eu`. The policy uses
it for the cross-border transfer rule (GDPR Art. 44):

- personal data going to a jurisdiction on the `non_adequate_jurisdictions`
  list (by default only `us`) is a `transfer` violation;
- this comes on top of any other violation;
- an empty jurisdiction never triggers this rule.

## Where you set it

=== "SDK"

    See [SDK integrations](../integrations.md).

    ```python
    tw.init("hr-agent", destinations={
        "search_db": "internal",
        "send_email": ("external", "us"),                          # (destination, jurisdiction)
        "notify": {"destination": "external", "allow": ["to"]},    # allow list
    }, llm_jurisdiction="us")
    ```

=== "Decorator"

    For code that does not use a framework:

    ```python
    from taintward.sdk.instrumentation import instrument_tool

    @instrument_tool(destination="external", jurisdiction="us")
    def post_to_crm(record: dict) -> str: ...
    ```

    !!! warning "The decorator's default is different"

        `@instrument_tool` defaults to `internal`, unlike the adapters.
        Always pass `destination=` on the decorator.

=== "MCP gateway"

    See [MCP gateway](../mcp-gateway.md).

    ```yaml
    defaults:
      destination: external
    tools:
      - match: "get_*"
        destination: internal
      - match: "send_*"
        destination: external
        jurisdiction: us
        mode: block
    ```

## Allow lists

Some tools need one argument in raw form: the recipient address of an email
tool, or the customer id a database query filters on. Name those arguments in
`allow` (SDK) or `passthrough_args` (gateway). They reach the tool as they
are.

They are still scanned, so the run's label and the violation flag stay
correct. The copy stored on the span is still masked.

!!! tip "Keep allow lists short"

    Every name on an allow list is a place where raw data is allowed to
    leave. Review these lists like you review access rights.
