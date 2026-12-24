# Quickstart

!!! abstract "In short"

    Two parts, about 5 minutes each. **Part 1** runs a demo agent with Docker
    and shows Taintward catching three leaks. **Part 2** adds Taintward to
    your own agent with `pip install` and about 10 lines of code. All data in
    the demo is fake.

## Part 1: the Docker demo

The demo is a small HR bot. It reads an employee record that holds a fake SSN
and a fake AWS key. Then it sends that data to four places: an internal store,
an LLM, an external API and a log. Every call becomes a span. The Taintward
collector checks each span against the policy, marks the leaks and removes
the raw values before the spans are stored.

```mermaid
flowchart LR
    B["HR bot<br/>demo container"]:::plain --> Q["query_db"]:::internal & S["internal_store"]:::internal & L["ask_llm"]:::llm & R["rag_retrieve"]:::rag & X["call_external_api"]:::external & W["write_log"]:::log
    Q & S & L & R & X & W -.-> C["taintward-collector<br/>checks the policy,<br/>removes raw values"]:::tw
    C -->|masked spans| J[("Jaeger<br/>localhost:16686")]:::plain
    classDef tw fill:#2b2414,stroke:#c9a55f,stroke-width:2px,color:#ece6d6
    classDef internal fill:#10261d,stroke:#4aa884,color:#ece6d6
    classDef llm fill:#1c1a2c,stroke:#9a8ed0,color:#ece6d6
    classDef external fill:#2a1218,stroke:#c9506a,color:#ece6d6
    classDef log fill:#2a2212,stroke:#c9a55f,color:#ece6d6
    classDef rag fill:#122230,stroke:#6a9cc0,color:#ece6d6
    classDef plain fill:#16211d,stroke:#2c3d36,color:#ece6d6
```

You only need Docker with the Compose plugin.

### Run it

<div class="tw-steps" markdown>

1. Clone the repo and start the stack:

    ```bash
    git clone https://github.com/DCchoudhury15/Taintward.git
    cd Taintward
    docker compose up --build
    ```

    The first build takes about 4 minutes, because the collector is
    compiled from source and the demo installs Presidio and spaCy. After
    that, `docker compose up` starts in a few seconds.

2. Wait for the demo to print `external API ack: ...` and exit with code 0.
   That is expected. The collector and Jaeger keep running.

3. Open <http://localhost:16686>, pick the service `taintward-hr-bot` and
   click **Find Traces**. Open the `hr_bot.run` trace.

</div>

What starts:

| service | what it does | host port |
|---|---|---|
| `jaeger` | trace viewer | 16686 (UI) |
| `taintward-collector` | receives spans and runs the `taint_policy` processor | 14319 (OTLP/HTTP) |
| `demo` | runs the HR bot once, then exits | none |

Both host ports listen on `127.0.0.1` only. The collector's receiver has no
login, and the UI shows span data, so neither should be open to the network.

### What you should see

The `hr_bot.run` trace has six spans. Three of them are leaks:

| span | destination | `taintward.policy.violation` |
|---|---|---|
| `query_db` | <span class="tw-dest internal">internal</span> | false |
| `internal_store` | <span class="tw-dest internal">internal</span> | false |
| `ask_llm` | <span class="tw-dest llm">llm</span> | **true** (pii_egress + transfer) |
| `rag_retrieve` | <span class="tw-dest rag">rag</span> | false |
| `call_external_api` | <span class="tw-dest external">external</span> | **true** (pii_egress + transfer) |
| `write_log` | <span class="tw-dest log">log</span> | **true** (pii_egress) |

To list only the leaks, type `taintward.policy.violation=true` in the
**Tags** box and search again.

Now click any span and look at `gen_ai.tool.call.arguments` and
`gen_ai.tool.call.result`:

- On the leaking spans (`ask_llm`, `call_external_api`, `write_log`) the SSN
  shows as `[PII]` and the AWS key as `[SECRET]`.
- On `internal_store` the SSN shows as a token like `103-48-0677`. It has the
  shape of an SSN, and the key holder can turn it back into the real value,
  but it is not the real value.
- The fake SSN `234-12-1234` and the fake key `AKIAIOSFODNN7EXAMPLE` appear
  nowhere.

??? example "Check the last point from the command line"

    ```bash
    curl -s -G http://localhost:16686/api/v3/traces \
      --data-urlencode query.service_name=taintward-hr-bot \
      --data-urlencode query.start_time_min=$(date -u -d '-1 hour' +%FT%TZ) \
      --data-urlencode query.start_time_max=$(date -u -d '+1 min' +%FT%TZ) \
      | grep -c -E '234-12-1234|AKIAIOSFODNN7EXAMPLE'
    ```

    It prints `0`.

### Things to try next

=== "Run the demo again"

    ```bash
    docker compose run --rm demo
    ```

    Each run adds one new trace.

=== "Change the policy"

    The policy file `collector/policy/pii_egress.rego` is mounted into the
    collector. Edit it, then restart the collector. No rebuild is needed.

    ```bash
    docker compose restart taintward-collector
    ```

    What the policy says is explained in [Policy](concepts/policy.md).

=== "Use SigNoz instead of Jaeger"

    The collector sends spans to the address in `OTLP_EXPORT_ENDPOINT`, as an
    OTLP gRPC `host:port`. The default is `jaeger:4317`. If SigNoz runs on
    the same machine on port 4317:

    ```bash
    OTLP_EXPORT_ENDPOINT=host.docker.internal:4317 \
      docker compose up --build --no-deps taintward-collector demo
    ```

    `--no-deps` skips Jaeger. In SigNoz, go to Traces and filter on
    `service.name = taintward-hr-bot` and
    `taintward.policy.violation = true`.

    For a remote SigNoz, use its address, for example
    `OTLP_EXPORT_ENDPOINT=signoz.example.com:4317`. The exporter uses plain
    gRPC without TLS. If your backend needs TLS, edit
    `collector/config.docker.yaml`. More backends are in
    [Send traces to SigNoz, Tempo or Jaeger](recipes/trace-backends.md).

=== "Also write spans to a file"

    The collector can also write every checked span as OTLP JSON, one object
    per line:

    ```bash
    TAINTWARD_TRACE_EXPORTERS='[otlp_grpc/backend, file]' docker compose up
    ```

    The file is `/var/lib/taintward/spans.jsonl` in the `taintward-spans`
    volume. To copy it out:

    ```bash
    docker compose cp taintward-collector:/var/lib/taintward/spans.jsonl .
    ```

    This file is one of the inputs of the
    [compliance report](evidence-report.md).

=== "Send your own agent's spans"

    Point your OTLP/HTTP exporter at `http://localhost:14319/v1/traces`. The
    collector runs the same policy on your spans. Part 2 below does exactly
    that.

The quickstart does not use host ports 4317, 4318 or 8080, so it can run next
to a local SigNoz.

## Part 2: protect your own agent

Keep the Docker stack from part 1 running. Your agent will send its spans to
the same collector, and you will see them in the same Jaeger.

### Install

You need Python 3.11 or newer. For an agent in TypeScript, see
[TypeScript](integrations.md#typescript).

```bash
python -m venv .venv && . .venv/bin/activate
pip install "taintward[langchain]"      # or [openai-agents], [llm], [mcp]
python -m spacy download en_core_web_sm
python -m spacy download xx_ent_wiki_sm   # optional: names in other languages
```

The first spaCy model finds names. Without it Taintward still runs, but it
logs one ERROR and falls back to pattern rules only (see
[Detection health](integrations.md#detection-health)). The second model is
optional. It handles names in German, French, Spanish, Italian, Dutch and
Swedish. Without it, text in those languages goes to the English model, which
misses more names there and mistakes more capitalized words for names.

To find more English names, install the medium model and pick it with an
environment variable:

```bash
python -m spacy download en_core_web_md
export TAINTWARD_NER_MODEL=en_core_web_md
```

It needs about 230 MB more memory and takes about the same time. The
[benchmark](benchmark.md#round-13-the-same-rules-in-both-sdks-and-a-larger-name-model)
has the numbers.

Set a key, so reversible tokens stay the same after a restart. Any 64 hex
characters work. This one is for the quickstart only:

```bash
export TAINTWARD_FPE_KEY=$(python -c "import os; print(os.urandom(32).hex())")
```

### Add it to your code

=== "LangGraph or LangChain"

    ```python
    import taintward as tw
    from langchain.agents import create_agent        # or langgraph.prebuilt.create_react_agent
    from langchain_openai import ChatOpenAI          # pip install langchain-openai

    tw.init("support-bot", endpoint="http://localhost:14319/v1/traces",
            destinations={"lookup_customer": "internal",
                          "send_email": {"destination": "external", "allow": ["to"]}})
    tools = tw.wrap_langchain_tools([lookup_customer, send_email])   # your @tool functions
    model = tw.protect_langchain_model(ChatOpenAI(model="gpt-4.1-mini"))
    agent = create_agent(model, tools)
    with tw.run("support-bot.run"):
        agent.invoke({"messages": [("user", "Email Alice Lee about her refund")]})
    ```

    What happens:

    - the model sees `<PERSON_1>` instead of `Alice Lee`, and the reply your
      code gets has the real name again;
    - `lookup_customer` is `internal`, so it gets reversible tokens;
    - `send_email` is `external`, so its body gets `[PII]` masks, but the
      `to` argument is on its `allow` list and reaches the tool as it is;
    - any tool you forgot to list is treated as `external`.

    No API key at hand? The repo has an offline version of this agent with a
    scripted model:

    ```bash
    python demo/langgraph_example.py --console --endpoint http://localhost:14319/v1/traces
    ```

=== "Plain OpenAI or Anthropic client"

    ```python
    import taintward as tw
    from openai import OpenAI

    tw.init("support-bot", endpoint="http://localhost:14319/v1/traces")
    client = tw.protect_openai(OpenAI())           # or tw.protect_anthropic(Anthropic())
    messages = [{"role": "user", "content": "Summarize: Alice Lee, SSN 234-12-1234, wants a refund."}]
    with tw.run("summarize"):
        reply = client.chat.completions.create(model="gpt-4.1-mini", messages=messages)
    print(reply.choices[0].message.content)        # real values restored
    ```

    The request that reaches OpenAI says `<PERSON_1>, SSN <SSN_1>`.

### See it

In Jaeger, pick the service `support-bot`. The `chat` span holds the redacted
request in `gen_ai.input.messages`. Spans that sent sensitive data to an
`llm`, `external` or `log` destination carry two flags:

- `taintward.violation=true`, set by the SDK inside your process;
- `taintward.policy.violation=true`, set by the collector when the span
  arrives.

## Next steps

<div class="grid cards" markdown>

-   **[How Taintward works](concepts/index.md)**

    Destinations, taint, placeholders, policy and evidence, in a few short
    pages.

-   **[Audit mode first, then enforce](recipes/audit-then-enforce.md)**

    How to add Taintward to a real agent without breaking it.

-   **[Kubernetes and Helm](deploy-kubernetes.md)**

    Run the collector and the gateway in a cluster. Then read
    [Scaling](scaling.md).

</div>

## Stop

```bash
docker compose down
```
