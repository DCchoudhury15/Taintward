# Policy

!!! abstract "In short"

    The policy decides whether a call is a **violation**. It has two rules:
    sensitive data going to `external`, `llm` or `log` (`pii_egress`), and
    personal data going to a country on the non-adequate list (`transfer`).
    It is one short Rego file. The SDK, the MCP gateway and the collector all
    apply the same rules, and the collector's answer is the one that counts.

## The two rules

The policy file is `collector/policy/pii_egress.rego`. For each call it gets
an input like this:

```json
{"sensitive": true, "classes": "pii,secret", "destination": "llm",
 "jurisdiction": "us", "tool": "ask_llm"}
```

```mermaid
flowchart LR
    S["A call"]:::plain --> Q1{"Sensitive?"}:::plain
    Q1 -->|yes| Q2{"Goes to external,<br/>llm or log?"}:::plain
    Q2 -->|yes| V1["pii_egress<br/>violation"]:::bad
    Q2 -->|"no: internal, rag"| OK2["allowed,<br/>still redacted"]:::ok
    Q1 -->|no| OK["no violation"]:::ok
    S --> Q3{"Has pii and goes to<br/>a non-adequate<br/>jurisdiction?"}:::plain
    Q3 -->|yes| V2["transfer<br/>violation"]:::bad
    classDef plain fill:#16211d,stroke:#2c3d36,color:#ece6d6
    classDef ok fill:#10261d,stroke:#4aa884,color:#ece6d6
    classDef bad fill:#2a1218,stroke:#c9506a,color:#ece6d6
```

| rule | it fires when | span attribute |
|---|---|---|
| `pii_egress` | `sensitive` is true and `destination` is `external`, `llm` or `log` | `taintward.policy.violation=true` |
| `transfer` | `classes` has `pii` and `jurisdiction` is in `non_adequate_jurisdictions` (default `{"us"}`) | `taintward.policy.transfer_violation=true` |

`internal` and `rag` are not violation destinations. Values sent there are
still redacted (tokens and masks), but sending sensitive data there is
allowed.

The policy's output is
`data.taintward.decision = {"redact": bool, "violations": [...]}`. `redact` is
true for every sensitive span, so raw values are removed from stored spans
whether or not the call was a violation.

## Who checks it, and when

```mermaid
flowchart LR
    subgraph proc["inside your process"]
        SDK["SDK<br/>before the call"]:::tw
    end
    GW["MCP gateway<br/>before and after<br/>the upstream call"]:::tw
    COL["Collector<br/>when the span arrives<br/>(final answer)"]:::tw
    SDK -->|span| COL
    GW -->|span| COL
    COL --> DB[("trace backend")]:::plain
    classDef tw fill:#2b2414,stroke:#c9a55f,stroke-width:2px,color:#ece6d6
    classDef plain fill:#16211d,stroke:#2c3d36,color:#ece6d6
    style proc fill:#0d1412,stroke:#2c3d36,color:#9aa69f
```

| where | when | what it does with the decision |
|---|---|---|
| SDK (`GuardedCall`, adapters) | before the call | redacts the input for the destination, and sets `taintward.violation` for the egress rule (it leaves the transfer rule to the collector) |
| MCP gateway | before and after the upstream call | redacts, blocks or only records, per tool `mode` |
| collector (`taint_policy` processor) | when the span arrives | writes `taintward.policy.*`, removes raw values still on the span |

The MCP gateway runs the same rules in Python. A test fails if the Python copy
and the Rego file ever differ.

The collector's answer is the one used in the evidence report
(`decided_by: collector`). Two safety details:

- it removes any `taintward.policy.*` attributes a sender already set, so a
  faked `violation=false` does not survive;
- if the policy fails to run, the collector **fails closed**: it masks
  everything it can and writes `taintward.policy.error`.

## Modes

The decision is the same everywhere. What happens next depends on the mode:

| mode | where | the destination receives | violation recorded |
|---|---|---|---|
| redact (default) | SDK, gateway | redacted values | yes |
| block | gateway | nothing: the call is refused with MCP error `-32001` | yes, `taintward.blocked=true` |
| audit | gateway `mode: audit`, SDK `TAINTWARD_DRY_RUN=1` | raw values | yes, `taintward.dry_run=true` |

!!! warning "Audit mode lets raw data through"

    Use audit mode only while rolling out, to see what would be flagged. See
    [Audit mode first, then enforce](../recipes/audit-then-enforce.md).

## Changing the policy

Edit the Rego file and restart the collector (no rebuild needed). On
Kubernetes, pass your own file to the Helm chart with
`--set-file collector.policy.rego=my.rego`.

The processor checks for these parts at startup, so keep them:

- `package taintward`
- a `decision` rule and `default redact := false`

Common changes:

- add a jurisdiction to `non_adequate_jurisdictions`;
- add `rag` to `sensitive_sinks` if a third party runs your vector store;
- add a rule on `input.tool` for a tool that must never see `secret` data.

!!! note "Keep the copies in step"

    If you change the set of violation destinations, the jurisdiction set or
    the rule names, also change the gateway copy in
    `taintward/gateway/policy.py`. The SDK's own egress set is
    `_EGRESS_SINKS` in `taintward/sdk/instrumentation.py`. The test in
    `tests/test_gateway.py` tells you when they differ.

## No LLM in the decision

The research model Taintward is based on (AgentRaft) asks a committee of three
LLMs whether each data flow was needed. Taintward uses this fixed policy
instead:

- the same input always gives the same decision;
- it costs far less than one LLM call;
- an auditor can read it.

See [AgentRaft mapping](../agentraft-mapping.md) for the full comparison.
