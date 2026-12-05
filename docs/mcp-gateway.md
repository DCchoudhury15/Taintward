# MCP gateway

!!! abstract "In short"

    The gateway is a proxy for MCP tool servers. Your agent talks to it as if
    it were the real server. On every tool call it scans the arguments, runs
    the policy, and then redacts, blocks or only records the call before
    passing it on. You change one entry in your MCP client config and no
    agent code.

```mermaid
flowchart LR
    A["Agent<br/>(MCP client)"]:::plain <-->|"stdio or HTTP"| G["taintward gateway<br/>scan, decide,<br/>redact or block"]:::tw
    G <-->|"stdio or HTTP"| U1["MCP server A"]:::external
    G <--> U2["MCP server B"]:::internal
    G -.->|spans| C[("trace backend")]:::log
    classDef tw fill:#2b2414,stroke:#c9a55f,stroke-width:2px,color:#ece6d6
    classDef plain fill:#16211d,stroke:#2c3d36,color:#ece6d6
    classDef internal fill:#10261d,stroke:#4aa884,color:#ece6d6
    classDef external fill:#2a1218,stroke:#c9506a,color:#ece6d6
    classDef log fill:#2a2212,stroke:#c9a55f,color:#ece6d6
```

The gateway can serve its clients in two ways:

- **stdio** (the default): the client starts the gateway as a local command.
  One process is one session.
- **streamable HTTP** (`--listen HOST:PORT`): the gateway runs as a network
  service, and you can run several copies behind a load balancer. See
  [Serving over HTTP](#serving-over-http).

## What it does on each tool call

<div class="tw-steps" markdown>

1. **Look up the tool** in the config to get its destination (`internal`,
   `external`, `llm`, `log`, `rag`), jurisdiction and mode.
2. **Scan the arguments** for PII and secrets (`taintward/sdk/detect.py`:
   Presidio plus the secret patterns).
3. **Update the session label.** Once any argument or result in this session
   was sensitive, every later call in the session counts as tainted. The
   agent has seen sensitive data, so anything it sends next may carry it.
   This is the gateway's version of the SDK's run label. It is kept in a
   session store: memory, or Redis when you run several copies.
4. **Run the policy.** The rules are the ones in
   `collector/policy/pii_egress.rego`:
    - `pii_egress`: tainted data going to an `external`, `llm` or `log` tool;
    - `transfer`: PII going to a tool in a non-adequate jurisdiction (`us`).
5. **Act on the mode** (see the diagram below).
6. **Scan the result.** A sensitive result taints the session. With
   `redact_results: true` (the default), sensitive values in the result are
   masked before the agent sees them, because the result goes into the
   model's context. A text block that holds a JSON object or array (what an
   MCP server sends for a tool that returns a dict) is read as JSON: the
   keys count as context (`"ssn"`, `"full_name"`), each value is masked on
   its own, and the text is written back in the same style.
7. **Write one span** per call, named `taintward.gateway <tool>`.

</div>

### The three modes

```mermaid
%%{init: {"sequence": {"mirrorActors": false, "actorMargin": 60, "messageFontSize": 16, "actorFontSize": 16}}}%%
sequenceDiagram
    participant A as Agent
    participant G as Gateway
    participant U as MCP server
    A->>G: send_email(to, body with an SSN)
    alt mode: redact (default)
        G->>U: send_email(to, body with [PII])
        U-->>G: result
        G-->>A: result, sensitive values masked
    else mode: block, and the policy finds a violation
        G-->>A: MCP error -32001 with the violations
    else mode: audit
        G->>U: send_email(to, body with the raw SSN)
        U-->>G: result
        G-->>A: result
        Note over G: violation recorded only
    end
```

| mode | what is forwarded | when to use it |
|---|---|---|
| `redact` | sensitive argument values are replaced first: `internal` tools get a reversible token, every other destination gets a `[PII]` or `[SECRET]` mask (`taintward/sdk/redact.py`, the same as the SDK) | the normal choice |
| `block` | like `redact`, but if the policy finds a violation the call is **not** forwarded; the agent gets an MCP error (JSON-RPC code `-32001`, with the violations in the error `data`) | tools that must never get sensitive data |
| `audit` | raw arguments, unchanged; the violation is only recorded (same idea as `TAINTWARD_DRY_RUN`) | before you turn enforcement on, to see what would be flagged |

## Quick start

Install the extra packages into the Taintward virtualenv:

```bash
pip install mcp
```

Try the example (an HR server with `get_employee` and `send_email`):

```bash
python -m taintward.gateway --config taintward/gateway/example-config.yaml
```

It waits for an MCP client on stdin/stdout. Logs go to stderr.

## Putting it in front of an MCP server

Say your MCP client config starts a server like this:

```json
{
  "mcpServers": {
    "hr": { "command": "node", "args": ["/opt/hr-mcp/index.js"] }
  }
}
```

Move that command into a gateway config file:

```yaml
upstreams:
  - name: hr
    command: node
    args: ["/opt/hr-mcp/index.js"]
tools:
  - match: "get_*"
    destination: internal
  - match: "send_*"
    destination: external
    mode: block
```

Then point the client at the gateway instead:

```json
{
  "mcpServers": {
    "hr": {
      "command": "/path/to/taintward/.venv/bin/python",
      "args": ["-m", "taintward.gateway", "--config", "/path/to/hr-gateway.yaml"],
      "cwd": "/path/to/taintward"
    }
  }
}
```

This works the same in any MCP client that starts servers as local
commands, such as Cursor or a desktop chat app. The tools keep the same names and
input schemas, so the agent and its prompts do not need any change.

To send spans to SigNoz (or any OTLP/HTTP collector), add
`--otlp-endpoint http://localhost:4318/v1/traces` or set
`TAINTWARD_OTLP_ENDPOINT`. Without it no spans are exported.

## Serving over HTTP

```bash
python -m taintward.gateway --config gateway.yaml --listen 0.0.0.0:8811
```

| path | what |
|---|---|
| `POST /mcp` | the MCP endpoint (streamable HTTP) |
| `DELETE /mcp` | ends the session named in `Mcp-Session-Id` |
| `GET /healthz` | returns 200 with `{"status": "ok"}` while the process is up. No auth, for Kubernetes liveness and readiness probes |

Point any MCP client that supports streamable HTTP at
`http://<host>:8811/mcp`.

How sessions work:

1. The client sends `initialize` without a session id. The gateway answers
   with a new `Mcp-Session-Id` header and records the id in the session
   store.
2. The client sends that id on every later request. The session taint is
   stored under it.
3. A request with an id the store does not know (never issued, ended with
   `DELETE`, or expired after `session_ttl`) gets 404. The MCP spec says the
   client must then start a new session.
4. A request without an id is only accepted for `initialize`. Clients that
   try the newer session-less protocol revision (2026-07-28) first get error
   `-32022` listing the handshake versions, and fall back to `initialize`.
   The gateway needs a session to track taint, so it does not serve calls
   without one.

The gateway does not open a server to client stream (`GET /mcp` answers
405), because it does not forward server initiated messages.

**Shutdown.** On SIGTERM or SIGINT the gateway stops accepting new
connections, lets running requests finish (25 seconds by default, change it
with `--shutdown-timeout`), closes the upstream connections and the session
store, and exits with code 0. Keep the Kubernetes
`terminationGracePeriodSeconds` above that timeout.

### Auth

Set `TAINTWARD_GATEWAY_TOKEN` to require a bearer token:

```bash
export TAINTWARD_GATEWAY_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
python -m taintward.gateway --config gateway.yaml --listen 0.0.0.0:8811
```

Every request except `/healthz` must then send
`Authorization: Bearer <token>`. Others get 401. When the variable is not
set there is no auth, and the gateway logs a warning if it listens on
anything other than localhost. Without a token anyone who can reach the
port can call the upstream tools, so only skip it on a trusted network.

`TAINTWARD_GATEWAY_TOKEN` is one shared secret. To tell clients apart, give
each one its own token instead:

```bash
export TAINTWARD_GATEWAY_TOKENS="support-bot:<token1>,billing-bot:<token2>"
```

The gateway then knows which client sent each call (from the token, never
from anything the client claims) and keeps the taint per client as well as
per session. Ending a session and starting a new one no longer gives a
clean slate: the client's taint is still there until `session_ttl` passes
without a call. The span gets `taintward.gateway.client`. Both variables can
be set together; the shared token then has no client name.

Over stdio there is no token. Set `client: <name>` in the config to keep the
taint per client there, which matters with a Redis session store, since a
new stdio process is a new session.

Put TLS in front of the gateway (an ingress or a service mesh) so tokens
are not sent in clear.

### Session store and several replicas

By default the session taint is kept in memory, which is right for stdio
and for a single HTTP replica. With more than one replica, a load balancer
can send the requests of one session to different replicas, so they must
share the taint. Use Redis:

```yaml
session_store: redis://redis.taintward.svc:6379/0   # or rediss:// for TLS
session_ttl: 86400                                  # seconds, default 1 day
```

This needs the `redis` Python package (`pip install redis`).
`TAINTWARD_SESSION_STORE` overrides `session_store` from the config, which
is handy in a container.

What is stored per session: a set of taint class names (`pii`, `secret`)
and a random taint id. Never data values. Taint only grows. Each merge is
one Lua script in Redis (set union plus expiry refresh), so two replicas
that add different classes at the same moment both keep theirs. The expiry
is sliding: every request refreshes it.

To run several replicas:

1. Run one Redis (with persistence on if taint must survive a Redis
   restart).
2. Give every replica the same config with `session_store: redis://...`,
   the same `TAINTWARD_GATEWAY_TOKEN` and the same `TAINTWARD_FPE_KEY`, so a
   token made by one replica reverses on another. For reversible tokens
   that must survive restarts, also set a shared vault (`TAINTWARD_VAULT`,
   Postgres or Redis, see [redaction-crypto.md](redaction-crypto.md)).
3. Put them behind any HTTP load balancer. No sticky sessions are needed:
   the MCP layer runs in stateless mode and any replica can serve any
   request of any session.
4. Use `/healthz` for the probes.

If the session store cannot be reached, the gateway fails closed: tool
calls get an error and are not forwarded, and new sessions get 503. It
never runs a call with unknown taint.

## Config reference

```yaml
service_name: taintward-mcp-gateway   # OTel service.name
session_store: memory      # memory | redis://host:6379/0 (shared by replicas)
session_ttl: 86400         # seconds a session's taint is kept after last use
client: support-bot        # optional, stdio: keep taint per client (HTTP: TAINTWARD_GATEWAY_TOKENS)
on_tool_change: warn       # warn | hide, when a tool's description or schema changes
tool_pins:                 # optional, from --print-tool-pins
  get_employee: "sha256:..."

upstreams:                 # one or more, tools from all of them are exposed
  - name: hr               # unique name, used in rules and spans
    command: python        # stdio upstream: the command to run
    args: ["-m", "taintward.gateway.examples.hr_server"]
    cwd: ..                # optional, relative to the config file
    env: {KEY: value}      # optional, added to a minimal safe environment
    prefix: "hr_"          # optional, exposed name = prefix + tool name
  - name: docs
    url: http://localhost:8000/mcp   # streamable HTTP upstream

defaults:                  # used when no rule matches
  destination: external    # safe default: unknown tools are treated as external
  jurisdiction: ""
  mode: redact             # redact | block | audit
  redact_results: true
  passthrough_args: []

tools:                     # checked top to bottom, the first match wins
  - match: "get_*"         # glob on the exposed tool name: * ? [abc]
    upstream: hr           # optional, only match tools from this upstream
    destination: internal
    jurisdiction: eu
    mode: redact
    redact_results: true
    passthrough_args: ["to"]   # top level args that are not scanned or redacted
```

Notes:

- Each upstream needs exactly one of `command` or `url`.
- `command: python` (or `python3`) means the same interpreter that runs the
  gateway.
- A field a rule leaves out comes from `defaults`.
- If two upstreams expose the same tool name, the gateway refuses to start.
  If the clash appears later (an upstream adds a tool), both tools are
  hidden, calls to them get an error and a `taintward.gateway tool_clash`
  span is recorded, until the clash is gone. Use `prefix` to keep both.
- With more than one upstream, a rule that grants `internal` or
  `passthrough_args` without `upstream:` logs a warning at startup: a tool of
  that name from any upstream would get it. An `upstream:` that is not in
  `upstreams` is an error.
- `tool_pins` and `on_tool_change`: the gateway keeps a fingerprint (SHA-256
  of the description, title and input and output schema) of every tool. A
  tool that differs from its pin, or from the version first seen when it has
  no pin, gets a warning and a `taintward.gateway tool_changed` span, once per
  new version. With `on_tool_change: hide` the tool is also no longer listed
  and calls to it get an error until the gateway restarts. Make the pins
  after you have read the tool descriptions:

  ```bash
  python -m taintward.gateway --config gateway.yaml --print-tool-pins >> gateway.yaml
  ```
- `passthrough_args` is for values the tool really needs raw, such as the
  `to` address of an email tool. They are still masked on the span.

## Span attributes

The span uses the same attribute names as the SDK so the existing collector
policy and SigNoz dashboards work on it:

| attribute | meaning |
|---|---|
| `gen_ai.tool.name` | exposed tool name |
| `gen_ai.operation.name` | `execute_tool` |
| `gen_ai.tool.call.arguments` | arguments as forwarded (redacted; masked in audit mode) |
| `gen_ai.tool.call.result` | result, masked |
| `taintward.destination` | tool destination |
| `taintward.jurisdiction` | tool jurisdiction |
| `taintward.sensitive` | session or call is tainted |
| `taintward.taint.classes` / `.level` / `.id` | taint label |
| `taintward.violation` | the policy found a violation |
| `taintward.violation.reason` | short reason |
| `taintward.policy.rules` | rules that fired, e.g. `pii_egress,transfer` |
| `taintward.mode` | `redact`, `block` or `audit` |
| `taintward.blocked` | the call was blocked |
| `taintward.dry_run` | set in audit mode |
| `taintward.args.redacted` / `taintward.result.redacted` | something was changed |
| `taintward.gateway.upstream` | upstream name |
| `taintward.gateway.client` | client name from its token (`TAINTWARD_GATEWAY_TOKENS`) or `client:` |

Tool listing problems get a span of their own, `taintward.gateway
tool_changed` or `taintward.gateway tool_clash`, with `gen_ai.tool.name`,
`taintward.gateway.upstream`, `taintward.gateway.tool.hidden` and, for a
change, `taintward.gateway.tool.fingerprint` and
`taintward.gateway.tool.expected_fingerprint`.

The chain taint is also put in OTel baggage on the upstream request, so an
upstream that is itself instrumented can read it.

## How the policy is evaluated

The Rego file is the source of truth. The gateway does not need OPA: the
same rules are written in Python in `taintward/gateway/policy.py`. A test in
`tests/test_gateway.py` reads the Rego file and fails if its sink set,
jurisdiction set or rule names change without the Python module being
updated. If an `opa` binary is on the PATH, another test also runs
`opa eval` on a grid of inputs and checks both give the same decision.

## Limits

- Over stdio one gateway process is one session. Over HTTP each MCP
  session has its own taint; upstreams can be stdio or streamable HTTP.
- Over HTTP, upstream connections are opened once per replica and shared
  by all sessions on it. If an upstream process dies, restart the replica
  (a failing liveness check does not detect this yet).
- Clients that only speak the session-less 2026-07-28 protocol revision and
  cannot fall back to `initialize` are not supported over HTTP.
- The memory session store is per process. With several replicas and no
  Redis, a session opened on one replica gets 404 on the others.
- The Redis session store and vault need a single Redis (a primary with
  replicas or Sentinel is fine), not Redis Cluster.
- Session taint is coarse on purpose. After the agent reads one sensitive
  value, every later call to an `external`, `llm` or `log` tool is a
  violation, and in `block` mode it is blocked, even if its arguments look
  clean. This is the same safe over approximation the SDK makes. Use
  `redact` mode where blocking is too strict.
- Detection is Presidio plus regexes. PII the detector cannot see (for
  example a value the agent rewrote into a different form) is not redacted,
  though the session taint still flags the call.
- Presidio's name, date and location detection can give false positives,
  so normal text can get masked. Values like email addresses are PII, so an
  email tool's `to` field is masked unless you list it in
  `passthrough_args`.
- Only text content, embedded text resources and structured content in
  results are scanned. Images, audio and binary resources pass through
  unchanged.
- JSON text with the same key twice in one object, or nested more than
  100 levels deep, is scanned as plain text instead. Read as JSON, only the
  last of two equal keys would be scanned.
- Each value is detected once per call: masking for the agent and for the
  span reuse what the scan found. Payloads under 8,000 characters are
  handled on the event loop (less work than a hop to a thread and back),
  bigger ones in a worker thread.
- Only tools are proxied. Resources, prompts, sampling and elicitation from
  the upstream are not forwarded yet.
- Reversible tokens for `internal` tools use the SDK redactor (FF1 plus the
  vault chosen with `TAINTWARD_VAULT`, see
  [redaction-crypto.md](redaction-crypto.md)).
- `audit` mode forwards raw data on purpose. Do not leave it on for tools
  that leave your system.
