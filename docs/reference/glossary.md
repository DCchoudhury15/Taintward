# Glossary

!!! abstract "In short"

    The words these docs use, in plain language. They are grouped by topic.
    Short terms (PII, MCP, OTLP and so on) also show their meaning when you
    hover over them on any page.

## Data

| word | meaning |
|---|---|
| **PII** | Personal data: anything that points to one person, such as a name, email address, phone number, address or SSN. |
| **secret** | A value that gives access to something: an API key, a token, a password, a private key. |
| **sensitive** | A value, call or run that holds PII or a secret, or that comes after one that did. |
| **class** | The kind of sensitive data: `pii` or `secret`. |
| **detection** | Finding sensitive values in text. Taintward uses Presidio and spaCy for names and places, plus pattern rules for ids and secrets. |
| **false alarm** | A value that detection marks as sensitive but is not. Measured on the [Detection benchmark](../benchmark.md). |

## Where data goes

| word | meaning |
|---|---|
| **destination** | The kind of place a call sends its input: `internal`, `llm`, `external`, `log` or `rag`. See [Destinations](../concepts/destinations.md). |
| **jurisdiction** | A short country or region code for a destination, such as `us` or `eu`. Used for the cross-border transfer rule. |
| **allow list** | Tool arguments that may pass raw, such as the `to` address of an email tool. |
| **egress** | Data leaving your systems: to a model provider, a third party or a log. |
| **sink** | The destination at the end of a data flow. |

## How values are replaced

| word | meaning |
|---|---|
| **redact** | Replace a sensitive value before it leaves. |
| **token** | A reversible replacement with the same shape (`234-12-1234` becomes `281-06-6172`). Made with format-preserving encryption (FF1). For `internal` destinations. |
| **placeholder** | A typed, numbered stand-in such as `<PERSON_1>`, sent to the model. The real value is put back in the answer. |
| **mask** | A fixed, one-way replacement: `[PII]` or `[SECRET]`. |
| **vault** | Where Taintward keeps the token to original value map: memory, SQLite, Postgres or Redis. |
| **restore** | Put the real values back into the model's answer before your code sees it. |

## Tracking

| word | meaning |
|---|---|
| **run** | One task of your agent, such as one user request. Taint is kept per run. |
| **taint** | A label that says "this run has touched sensitive data". It only grows during a run. See [Taint and runs](../concepts/taint-and-runs.md). |
| **baggage** | OpenTelemetry key-value pairs that travel with a request from one call to the next. Taintward puts the taint label there, never the value. |
| **session** | The MCP gateway's version of a run: one MCP client connection. |

## Policy and enforcement

| word | meaning |
|---|---|
| **policy** | The rules that decide what is a violation. A Rego file, `collector/policy/pii_egress.rego`. |
| **violation** | Sensitive data going where the policy does not allow it. |
| **`pii_egress`** | The main rule: sensitive data going to `external`, `llm` or `log`. |
| **`transfer`** | The cross-border rule: personal data going to a jurisdiction on the non-adequate list (by default `us`). |
| **redact mode** | Replace values and let the call happen. The default. |
| **block mode** | Refuse the call when it is a violation (MCP gateway only). |
| **audit mode** | Let raw values pass and only record what would have been flagged. For rollout. |
| **fail closed** | When something breaks, mask everything instead of letting raw values through. |

## Tracing

| word | meaning |
|---|---|
| **OpenTelemetry (OTel)** | The open standard for traces, metrics and logs. Taintward writes its records as OpenTelemetry spans. |
| **span** | One record of one call: its name, start and end time, and attributes. |
| **trace** | All the spans of one request, linked together. |
| **attribute** | A key-value pair on a span, such as `taintward.destination=llm`. All are listed in [Span attributes](span-attributes.md). |
| **collector** | A service that receives spans, processes them and sends them on to a trace backend. |
| **OTLP** | The format used to send spans to a collector or backend, over HTTP or gRPC. |
| **trace backend** | Where spans are stored and searched: SigNoz, Jaeger, Grafana Tempo. |

## Evidence

| word | meaning |
|---|---|
| **evidence log** | An append-only file of violations. Any later edit, reorder or delete shows up when it is checked. |
| **hash tree (Merkle tree)** | A way to combine many record hashes into one root hash. Changing any record changes the root. |
| **checkpoint** | A signed snapshot of the log's size and root hash at one moment. |
| **proof** | A small file that shows one record is in the log, checkable with only the public key. |
| **evidence report** | One HTML file for a time window that says whether raw sensitive values reached a model, a third party or a log. |

## Tools and protocols

| word | meaning |
|---|---|
| **MCP** | Model Context Protocol: a standard way for an agent to call tools that live on a separate tool server. |
| **MCP gateway** | Taintward's MCP proxy. The agent talks to it as if it were the real tool server. |
| **Rego** | The policy language of Open Policy Agent (OPA). |
| **Presidio** | Microsoft's open source library for finding personal data. |
| **FF1** | A NIST standard method (SP 800-38G) for format-preserving encryption. |
| **Ed25519** | A public key signature method, used to sign checkpoints. |
| **Helm** | The package manager for Kubernetes. Taintward ships a Helm chart. |
