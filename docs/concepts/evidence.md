# Evidence

!!! abstract "In short"

    Taintward keeps three kinds of records. **Spans** say what happened on
    each call. The **evidence log** proves that recorded violations were not
    edited or deleted later. The **report** says, for a time window, whether
    any raw sensitive value reached a model, a third party or a log.

| record | the question it answers | made by |
|---|---|---|
| spans | what happened on each call? | SDK, gateway, collector |
| evidence log | were recorded violations changed or deleted later? | `taintward-evidence record` |
| report | in this period, did raw sensitive data reach an LLM or a third party? | `taintward-report` |

```mermaid
flowchart LR
    A["SDK, gateway,<br/>collector"]:::tw -->|every call| S[("spans")]:::log
    S -->|violations| E["evidence log"]:::tw
    S -->|a time window| R["report"]:::tw
    E -->|"checkpoints,<br/>proofs"| P["reviewer"]:::plain
    R --> P
    classDef tw fill:#2b2414,stroke:#c9a55f,stroke-width:2px,color:#ece6d6
    classDef log fill:#2a2212,stroke:#c9a55f,color:#ece6d6
    classDef plain fill:#16211d,stroke:#2c3d36,color:#ece6d6
```

## Spans

Every wrapped call creates one OpenTelemetry span. It holds the destination,
the taint label, the policy decision, and the redacted input and output.
Spans go to your normal trace backend. All attribute names are listed in
[Span attributes](../reference/span-attributes.md).

Spans are the raw material for everything else. They are only as complete as
your tracing: sampling, retention limits and dropped spans all reduce what is
counted.

## Evidence log

The evidence log is a list of violations, one JSON record per line, stored as
a hash tree (Merkle tree). Each record's hash feeds into one root hash. If any
record is edited, reordered or removed, the root hash changes.

- **Sharded.** There is one file per tenant per UTC day, inside an evidence
  directory, so many writers can add records at the same time.
- **Signed checkpoints.** A checkpoint lists every shard with its size and
  root hash, the hash of the previous checkpoint, and an Ed25519 signature.
  It also holds a consistency proof (RFC 9162) for every shard that grew.
  Because of that proof, old records cannot be rewritten without the check
  failing, even by someone who has the signing key.
- **Proof for one record.** `prove-shard` writes a small file with one
  record, its path in the tree and the signed checkpoint. A third party can
  check it with only the public key.

!!! note "What the log does not prove"

    The log proves that recorded violations were not changed later. It does
    not prove that every call was recorded.

## Report

`taintward-report` reads spans for a time window from Jaeger, SigNoz
(ClickHouse) or OTLP JSON files, and writes one HTML file (or JSON).

Its key part is the **raw value check**. For every call to an `llm`,
`external`, `log` or `rag` destination, it scans the recorded input for raw
sensitive values. The summary says "0 raw sensitive values were sent" only
when all three are true:

1. every such call had its input recorded;
2. none ran in audit mode on sensitive data;
3. the scan found nothing.

Otherwise it says what could not be confirmed.

The report carries its data as JSON with a SHA-256 digest. It can also include
an evidence log section with the newest signed checkpoint.

How to make and read it: [Compliance report and evidence log](../evidence-report.md)
and the recipe [Monthly report for a security review](../recipes/monthly-report.md).
