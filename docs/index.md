---
title: Taintward
hide:
  - navigation
  - toc
---

<div class="tw-hero" markdown>

<div markdown>

<p class="tw-kicker">Open source · Apache-2.0 · built on OpenTelemetry</p>

<h1>Use customer data in your agent, <em>without leaking it.</em></h1>

<p class="tw-lede">
Taintward sits between your AI agent and the places its data goes. It
<strong>finds</strong> personal data and secrets in every tool call and model
call, <strong>replaces</strong> them with a safe version that fits each
destination, and <strong>keeps a record</strong> you can show to a security
reviewer.
</p>

[Start the 5 minute quickstart](quickstart.md){ .md-button .md-button--primary }
[How it works](concepts/index.md){ .md-button }

</div>

<div class="tw-try" data-start="llm">
  <p class="tw-label">Your agent sends</p>
  <div class="tw-msg">Refund for <mark>Alice Lee</mark>, SSN <mark>234-12-1234</mark>, email <mark>alice.lee@example.com</mark></div>
  <p class="tw-label">Pick where it goes</p>
  <div class="tw-dests">
    <button type="button" data-dest="internal">internal</button>
    <button type="button" data-dest="llm">llm</button>
    <button type="button" data-dest="external">external</button>
    <button type="button" data-dest="log">log</button>
    <button type="button" data-dest="rag">rag</button>
    <button type="button" data-dest="raw">no Taintward</button>
  </div>
  <p class="tw-label">What actually leaves</p>
  <div class="tw-msg out">Refund for <mark>&lt;PERSON_1&gt;</mark>, SSN <mark>&lt;SSN_1&gt;</mark>, email <mark>&lt;EMAIL_1&gt;</mark></div>
  <p class="tw-why">The model gets numbered placeholders. The real values are put back into the answer before your code sees it.</p>
</div>

</div>

## What it does, step by step

Click a step to see what happens to the message above.

<div class="tw-explorer" markdown>
  <ul class="tw-stages" role="tablist">
    <li><button type="button" role="tab"><span class="dot">1</span>Detect</button></li>
    <li><button type="button" role="tab"><span class="dot">2</span>Track</button></li>
    <li><button type="button" role="tab"><span class="dot">3</span>Decide</button></li>
    <li><button type="button" role="tab"><span class="dot">4</span>Replace</button></li>
    <li><button type="button" role="tab"><span class="dot">5</span>Record</button></li>
    <li><button type="button" role="tab"><span class="dot">6</span>Report</button></li>
  </ul>
  <div class="tw-stage" role="tabpanel" markdown>

#### 1. Detect

Every input and output of a tool call is scanned for personal data (names,
emails, SSNs, phone numbers) and secrets (API keys, tokens, passwords).
Detection uses Presidio and pattern rules. There is no LLM in this step.

```text
found: PERSON "Alice Lee", US_SSN "234-12-1234", EMAIL "alice.lee@example.com"
```

  </div>
  <div class="tw-stage" role="tabpanel" markdown>

#### 2. Track

Once a call touches sensitive data, a small label travels with the request to
every later call in the same run. The label says *what kind* of data was seen
(`pii`, `secret`), never the value. So even if a model rewrites the record into
a summary, the summary is still marked as sensitive.

```text
taint.classes = pii      taint.id = 7f3c…      (no values)
```

  </div>
  <div class="tw-stage" role="tabpanel" markdown>

#### 3. Decide

A small, readable policy decides if the call is a violation. The main rule:
sensitive data going to an `external`, `llm` or `log` destination is a
violation. Personal data going to a country without an adequacy decision
(such as `us`) is a second, separate violation.

```text
destination = llm  ->  violation: pii_egress
```

  </div>
  <div class="tw-stage" role="tabpanel" markdown>

#### 4. Replace

Before the call is made, each sensitive value is replaced. What it becomes
depends only on where the call goes: a reversible token, a numbered
placeholder, or a one-way mask. Try the buttons at the top of the page.

```text
llm:      Refund for <PERSON_1>, SSN <SSN_1>, email <EMAIL_1>
external: Refund for [PII], SSN [PII], email [PII]
```

  </div>
  <div class="tw-stage" role="tabpanel" markdown>

#### 5. Record

Each call becomes one OpenTelemetry span that holds the destination, the label
and the decision, with values already masked. Violations can also go into an
append-only evidence log with signed checkpoints, so nobody can quietly edit
them later.

```text
span ask_llm   taintward.destination=llm   taintward.policy.violation=true
```

  </div>
  <div class="tw-stage" role="tabpanel" markdown>

#### 6. Report

`taintward-report` reads the spans for a time window and writes one HTML
file. It says, with numbers, whether any raw sensitive value reached a model,
a third party or a log. You can hand it to a customer's security team.

```text
0 raw sensitive values were sent to llm, external, log or rag destinations
```

  </div>
</div>

## Three ways to add it

<div class="grid cards" markdown>

-   **Python SDK**

    ---

    A few lines of code. Wrap your LangChain or LangGraph tools, your chat
    model, OpenAI Agents SDK tools, or a plain OpenAI or Anthropic client.
    You give one map of tool names to destinations.

    [SDK integrations](integrations.md)

-   **MCP gateway**

    ---

    No code changes. Point your MCP client at `taintward-gateway` instead of
    the real server. Every tool call is checked, and per tool it is
    redacted, blocked or only recorded.

    [MCP gateway](mcp-gateway.md)

-   **Policy collector**

    ---

    One place for every service. An OpenTelemetry collector that runs the
    policy on every span and removes raw values before spans are stored.

    [Policy collector](guides/collector.md)

</div>

Most teams use the SDK or the gateway inside each agent, and the collector in
front of their trace backend.

```mermaid
flowchart LR
    S["Taintward<br/>SDK or MCP gateway<br/>inside your agent"]:::tw
    S -->|reversible tokens| I["Your database<br/><i>internal</i>"]:::internal
    S -->|placeholders| L["LLM provider<br/><i>llm</i>"]:::llm
    S -->|one-way masks| X["Third party API<br/><i>external</i>"]:::external
    S -.->|spans| C["Taintward collector<br/>runs the policy"]:::tw
    C -.->|masked spans| B[("SigNoz, Jaeger<br/>or Tempo")]:::log
    classDef tw fill:#2b2414,stroke:#c9a55f,stroke-width:2px,color:#ece6d6
    classDef internal fill:#10261d,stroke:#4aa884,color:#ece6d6
    classDef llm fill:#1c1a2c,stroke:#9a8ed0,color:#ece6d6
    classDef external fill:#2a1218,stroke:#c9506a,color:#ece6d6
    classDef log fill:#2a2212,stroke:#c9a55f,color:#ece6d6
```

## Who it is for

<div class="grid cards" markdown>

-   **Teams shipping an agent that touches customer data**

    You need to stop that data from reaching an LLM provider, a third party
    API or a log in raw form.

-   **Platform and security engineers**

    You want one policy for many agents, enforced in a collector or an MCP
    gateway, without changing agent code.

-   **Anyone answering a security questionnaire**

    "Do you send our data to LLM providers?" You need numbers and records
    that can be checked, not a promise.

</div>

!!! note "What it is not"

    Taintward is not a general DLP product, a network proxy or a replacement
    for access control. It only sees the data that passes through the tools
    and model calls it wraps. Each guide lists its own limits.

## Where to go next

<div class="tw-path" markdown>
[<span>5 minutes</span>See it work with Docker](quickstart.md)
[<span>Understand</span>How Taintward works](concepts/index.md)
[<span>Recipe</span>Protect a LangGraph agent](recipes/langgraph-support-bot.md)
[<span>Recipe</span>Protect an MCP server](recipes/github-mcp-gateway.md)
[<span>Roll out</span>Try it safely in production](recipes/audit-then-enforce.md)
[<span>Prove it</span>Answer a security review](recipes/monthly-report.md)
[<span>Look up</span>Every setting](reference/configuration.md)
[<span>Words</span>Glossary](reference/glossary.md)
</div>
