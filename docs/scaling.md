# Scaling Taintward

!!! abstract "In short"

    For many agents, run the policy collector as several pods behind an
    autoscaler. Optionally, put a small routing tier in front, so all spans
    of one trace go to the same pod. This page shows the layout, what one pod
    can handle (measured), and how to size a deployment. The install steps
    are in [Kubernetes and Helm](deploy-kubernetes.md).

## The layout

```mermaid
flowchart LR
    subgraph Agents["agent pods (any number)"]
        A1["agent + SDK"]
        A2["agent + SDK"]
    end
    subgraph Route["routing tier (optional)"]
        R["load_balancing exporter<br/>routing_key: traceID"]
    end
    subgraph Policy["policy tier (HPA on CPU)"]
        P1["collector<br/>taint_policy"]
        P2["collector<br/>taint_policy"]
    end
    B[("backend<br/>SigNoz / Jaeger / OTLP")]
    Agents -->|OTLP| Route
    Agents -.->|OTLP, without routing tier| Policy
    Route -->|"all spans of a trace<br/>to one pod"| Policy
    Policy -->|OTLP| B

    subgraph GW["MCP gateway (HPA on CPU)"]
        G1["gateway"]
        G2["gateway"]
    end
    C["MCP clients"] --> LB["Service /<br/>load balancer"] --> GW
    GW <--> RD[("Redis<br/>session taint")]
    GW -->|OTLP spans| Policy
    style Agents fill:#0d1412,stroke:#2c3d36,color:#9aa69f
    style Route fill:#0d1412,stroke:#2c3d36,color:#9aa69f
    style Policy fill:#0d1412,stroke:#2c3d36,color:#9aa69f
    style GW fill:#0d1412,stroke:#2c3d36,color:#9aa69f
```

There are three parts:

1. **The SDK in each agent.** It detects sensitive data, tags the call chain
   and masks values before they leave the process. It scales with the
   agents themselves: every agent process does its own detection.
2. **The collector tier.** Agents send spans here. The `taint_policy`
   processor runs the Rego policy on each span, writes the
   `taintward.policy.*` attributes and removes any raw PII or secret that is
   still in the span. Then the spans go to the backend. The pods hold no
   state, so the HPA can add and remove them freely.
   * With one policy pod, or when you do not care which pod sees which span,
     agents send straight to the policy Service.
   * With the **routing tier** on, agents send to a small collector that uses
     the `load_balancing` exporter with `routing_key: traceID`. Every span of
     one agent run then reaches the same policy pod. It finds the policy
     pods through a headless Service and re-reads it every 5 seconds, so new
     pods get traffic quickly. When a pod goes away, the routing tier retries
     the data on the remaining pods (this was tested during a rollout: no
     span was lost).
3. **The MCP gateway.** For agents that use MCP tools, the gateway sits
   between the MCP client and the MCP servers. Run several replicas behind
   the Kubernetes Service (or any load balancer). The session taint lives in
   a shared Redis (`session_store: redis://...`), so any replica can answer
   any request of a session; no sticky sessions are needed.

The backend (SigNoz, Jaeger, ...) scales on its own and is not covered here.

## Measured numbers

All numbers come from the scripts in `loadtest/` on one laptop (12th Gen
Intel Core i5-1235U, 12 logical CPUs, 15 GB RAM) while other work was
running, so they are rough. Re-run them on your own hardware; each script
prints a table and writes it to `loadtest/results/`.

### Collector (`loadtest/collector/run.sh`)

Spans per second per CPU core, through memory_limiter, taint_policy and batch:

| spans | spans/s per core |
|---|---:|
| every span is a violation (sensitive data to an external sink, gets redacted) | about 4,000 |
| clean spans (Rego runs, nothing to redact) | about 17,000 |
| no taint_policy at all (baseline) | about 60,000 |

Throughput grew with cores up to the 4 CPUs tested, at the same rate per
core. Details: [loadtest/results/collector.md](../loadtest/results/collector.md).

### SDK (`loadtest/sdk_throughput.py`)

Wrapped tool calls per second in one agent process (spans go to an
in memory exporter, so no network time). The payloads are small: `clean`
is three fields with nothing sensitive, `leak` carries a name, an SSN, an
email and an AWS key.

Two runs. **Same payload**: the same two payloads on every call, so after
the first call the detection cache answers. **Fresh**: every call carries
an SSN, email and note the SDK has never seen (`--fresh`), so detection
runs every time. Real traffic sits between the two.

| payload | 1 thread | 2 threads | 4 threads | 8 threads | 2 processes | 4 processes | 8 processes |
|---|---:|---:|---:|---:|---:|---:|---:|
| clean, same payload | 6,288 | 5,392 | 4,964 | 5,201 | 9,991 | 14,328 | |
| leak, same payload | 4,508 | 4,403 | 5,138 | 4,858 | 6,924 | 9,925 | |
| clean, fresh | 1,923 | 1,402 | 972 | 816 | 2,690 | 3,830 | 5,117 |
| leak, fresh | 1,185 | 906 | 725 | 621 | 1,831 | 2,550 | 3,360 |

Details: [sdk-current.md](../loadtest/results/sdk-current.md) and
[sdk-fresh.md](../loadtest/results/sdk-fresh.md). The old numbers on this
page (October 2026, before the fast detection path) were 40 and 20 calls/s
for one thread.

**Use processes, not threads.** Detection is Python code, and Python runs
one thread at a time per process (the GIL). With fresh data, 8 threads do
about half the work of 1. On this laptop most of that loss comes from the
operating system moving the busy thread between cores, often onto the
slower efficiency cores: pinned to one core, 8 threads keep 90% of the
one-thread rate. Either way, threads never use more than one core.
Processes do: 8 processes did 2.8 times the work of 1 here, and closer to
8 times on a server whose cores are all the same.

**Big payloads.** One wrapped call with fresh rows of customer data
(same machine, back to back with the code before round 4 of the
[benchmark](benchmark.md#round-5-big-payloads-and-async-agents)):

| payload | before | now |
|---|---:|---:|
| 1 KB | 6.1 ms | 3.4 ms |
| 100 KB | 331 ms | 154 ms |
| 1 MB | 4.7 s | 1.5 s |
| 5 MB | 23.5 s | 7.3 s |

That is about 1.5 s per MB, and it grows in a straight line with size.
spaCy reads big batches on 2 threads (`TAINTWARD_NER_THREADS`), as its
heavy maths runs outside the GIL. One value over
`TAINTWARD_DETECT_MAX_CHARS` (500,000 characters) is not scanned but
masked whole.

**Async agents.** An `async def` tool with a payload over about 8 KB is
scanned in a worker thread, so the event loop keeps serving other tasks.
Before, the loop stopped for the whole scan: 4 seconds for a 1 MB payload.
Now the longest stop is about 50 ms.

**Memory.** One process with the detector loaded uses about 440 MB, most
of it the two spaCy models; with the multilingual model off
(`TAINTWARD_NER_MULTILINGUAL_MODEL=off`) about 160 MB. The detection cache
is bounded (4,096 entries by default) and a call's own memo is dropped when
the call ends.

To re-run:

```bash
.venv/bin/python loadtest/sdk_throughput.py --processes 2 4 --label current
.venv/bin/python loadtest/sdk_throughput.py --fresh --processes 2 4 8 --label fresh
```

### MCP gateway (`loadtest/gateway_throughput.py`)

Tool calls per second through the gateway in front of the example HR MCP
server (`list_departments` is clean, `get_employee` returns an SSN and an
AWS key that the gateway masks):

| transport | gateway processes | concurrent clients | clean calls/s | sensitive calls/s |
|---|---:|---:|---:|---:|
| stdio | 1 | 1 session | 233 | 232 |
| stdio | 1 | 4 in flight | 361 | 370 |
| HTTP | 1 | 1 | 143 | 139 |
| HTTP | 1 | 8 | 239 | 233 |
| HTTP | 2 | 8 | 291 | 296 |
| HTTP | 4 | 8 | 306 | 314 |

One gateway process does about 140 to 370 calls/s, and the sensitive tool
costs about the same as the clean one: for these small results the time
goes into the MCP round trips, not the scanning. More clients add
throughput up to a point. More processes add less here than they would on
a server, because the load generator (one Python process), the gateways and
their upstream servers all shared one laptop. With pods on their own cores,
plan for about 150 calls/s per replica for small results; large results
cost about 1.5 to 2 s of CPU per MB, as in the SDK. A JSON result is read
value by value since [round 7](benchmark.md#round-7-tool-results-through-the-gateway);
before, it was read as one string, about 10 times slower, and a result over
500,000 characters was masked whole. Details:
[loadtest/results/gateway-current.md](../loadtest/results/gateway-current.md).
The old numbers on this page (October 2026) were 20 to 28 calls/s per
process.

## How to size a deployment

Start from the number of spans per second your agents send. Count every
tool call, LLM call and agent step as one span (most agents send 5 to 20
spans per run).

**Collector tier.** Plan for about 4,000 spans/s per core if you expect
most spans to carry sensitive data, and about 10,000 for a normal mix. Then
add room for peaks:

```
cores = peak spans/s / 4,000   (worst case)
pods  = cores / CPU limit per pod, at least 2
```

Example: 200 agents, each running one task per 10 seconds with 10 spans per
task, is 200 spans/s. That is far below one core, so the default 2 pods
(for availability) are enough. 20,000 spans/s worst case needs about 5
cores, so 5 pods with 1 CPU each, or 3 with 2 CPUs; set the HPA maximum
above that.

The defaults (`requests.cpu: 500m`, `limits.cpu: 2`, HPA target 70%) scale a
pod out when it averages more than 350m CPU, which is about 1,400 worst case
spans/s per pod. Raise `requests.cpu` if you would rather run fewer, bigger
pods. Memory stays low (the policy keeps no state); 256Mi to 512Mi per pod
is plenty, and `memory_limiter` refuses data (the SDK retries) before the
pod would run out of memory.

**Routing tier.** It only forwards, which is much cheaper than the policy
work. One routing pod per 4 to 8 policy pods is a safe start, or a DaemonSet
with one per node.

**Gateway.** Size it by tool calls per second, not spans:

```
pods = peak tool calls/s / 150   (small results, measured above)
```

Add CPU for large results (about 1.5 s per MB scanned). Give each pod about
1 CPU and 1 GiB of memory (Presidio and spaCy are loaded in every process,
about 440 MB). Use Redis for sessions as soon as there is more than one
replica.

## Limits

* **SDK detection is the slowest step.** About 3 ms for a 1 KB call and
  1.5 s per MB on a laptop core, and threads do not add throughput. This is
  the number to watch for tool heavy agents and big tool results. Scale with
  processes.
* **The gateway is one Python process per pod.** Scale it out with
  replicas, not threads.
* **The collector's redaction regexes** cost about 4 times as much as the
  Rego decision itself. Fine at the numbers above, but it is the first thing
  to optimize in the Go processor if needed.
* **One sender is serial.** One OTLP exporter keeps one request in flight.
  A single very busy agent process is limited by its own exporter, not by
  the collector tier.
* **Policy changes restart the collector pods** (rolling, with the PDB
  keeping at least one up). Senders retry, and the routing tier re-routes,
  but expect a short bump in latency.
* **The routing tier can drop data** if every policy pod is down for longer
  than its retry window (2 minutes) or its queue (5,000 batches) fills.
* **Detection without spaCy is weaker.** If Presidio or spaCy cannot load,
  `taintward/sdk/detect.py` falls back to its regex rules only (no names or
  places) and `health()` says so; `TAINTWARD_FAIL_CLOSED=1` refuses calls
  to non-internal sinks instead. The
  gateway image checks detection at build time for this reason (see
  [loadtest/results/kind-verification.md](../loadtest/results/kind-verification.md)).
* **The file exporter writes per pod.** With several pods you get several
  files; use a backend for anything you need in one place.
* **The image is about 85 MB.** The `load_balancing` exporter brings in the
  Kubernetes and AWS resolver clients (about 35 MB of it).
* The load tests ran on one laptop with the load generator on the same
  machine, so absolute numbers on server hardware will be higher.
