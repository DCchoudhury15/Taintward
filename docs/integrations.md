# SDK integrations

!!! abstract "In short"

    You do not have to change each tool. You write **one map** of tool names
    to destinations, then pass your tools, your model or your LLM client
    through an adapter (`wrap_..._tools`, `protect_...`). Each wrapped call
    is scanned, redacted for its destination and recorded as a span. Your
    agent code stays the same.

## What a wrapped call does

```mermaid
%%{init: {"sequence": {"mirrorActors": false, "actorMargin": 90, "messageFontSize": 16, "actorFontSize": 16, "noteFontSize": 15}}}%%
sequenceDiagram
    participant A as Agent
    participant T as Taintward gate
    participant X as Tool or model
    A->>T: call with real values
    T->>T: 1. detect PII and secrets
    T->>X: 2. input redacted for the destination
    X-->>T: result
    T->>T: 3. scan the result, update the run label
    T-->>A: 4. result (model answers get real values back)
    Note over A,X: one span per call, with values masked
```

Every adapter goes through the same gate as the `@instrument_tool` decorator
(`taintward.sdk.instrumentation.GuardedCall`, which calls
`taintward.sdk.detect` and `taintward.sdk.redact.redact_payload`). So
detection and redaction behave the same in every framework. The adapters
live in `taintward/sdk/integrations/`.

## Install

| framework | extra | tools | model |
|---|---|---|---|
| LangChain, LangGraph | `langchain` | `wrap_langchain_tools` | `protect_langchain_model` |
| OpenAI Agents SDK | `openai-agents` | `wrap_function_tools` | `protect_openai` |
| CrewAI | `crewai` | `wrap_crewai_tools` | `protect_crewai_llm` |
| LlamaIndex | `llamaindex` | `wrap_llamaindex_tools` | `protect_llamaindex_llm` |
| Pydantic AI | `pydantic-ai` | `wrap_pydantic_ai_tools`, `wrap_pydantic_ai_toolset` | `protect_pydantic_ai_model` |
| Google ADK | `google-adk` | `wrap_adk_tools` | `protect_adk_model` |
| LiteLLM | `litellm` | | `protect_litellm`, proxy `TaintwardGuardrail` |
| OpenAI, Anthropic clients | `llm` | | `protect_openai`, `protect_anthropic` |

```bash
pip install "taintward[crewai]"      # or any extra above
python -m spacy download en_core_web_sm
```

Every name above is also on the top level package (`taintward.wrap_crewai_tools`).

Your agent is written in TypeScript? See [TypeScript](#typescript).

## Setup

```python
from taintward.sdk import integrations as taintward

taintward.init(
    "hr-agent",                       # service.name in SigNoz
    destinations={
        "search_db": "internal",
        "cache_record": "internal",
        "send_email": ("external", "us"),           # (destination, jurisdiction)
        "notify": {"destination": "external", "allow": ["to"]},
    },
)
```

- `endpoint` sets the OTLP/HTTP traces URL (default `http://localhost:4318/v1/traces`).
- `console=True` also prints spans.
- `llm_jurisdiction="us"` tags LLM request spans.
- `placeholders=False` sends `[PII]` masks to the LLM instead of placeholders
  (see [Placeholders](#placeholders-the-model-can-still-do-its-job)).
  `placeholder_vault=` and `placeholder_ttl=` keep placeholders of long
  conversations in a vault.
- `tracer=...` uses your own tracer and skips the global tracing setup (useful
  in tests, or when the app already set up OpenTelemetry).

Destinations are `internal`, `external`, `llm`, `log` and `rag`. A typo raises
`ValueError` at startup.

### Tools that are not in the map

They are treated as `external`. An unknown tool may send data anywhere, so it
gets the non-reversible mask (`[PII]`, `[SECRET]`) and its span is flagged when
the run has touched sensitive data. Marking a tool `internal` is an explicit
choice to trust it with reversible tokens. If you forget a trusted tool, it
only sees masks; if the default were `internal`, a forgotten tool would get
data it should not. You can change the default with `default_destination=`.

### The `allow` list

`allow` names tool arguments that pass through unredacted, for example the
recipient address of an email tool (an email address is PII, so it would be
masked otherwise). Use it only for arguments the tool really needs. The values
are still scanned, so the taint label and the violation flag stay correct.

### One run, one trace

```python
with taintward.run("hr-agent.run"):
    agent.invoke(...)
```

`run()` creates one root span for the run and starts with a clean taint slate.
It also keeps the run's taint visible across the threads and asyncio tasks
that frameworks use to run tools, so a later tool or LLM call in the same run
is still flagged after an earlier tool read sensitive data. Without `run()`,
redaction still works (it is based on what is detected in each input), but the
chain taint can be lost between tools.

## Placeholders: the model can still do its job

With plain masks the model gets `[PII]` and loses the meaning of the task.
"Write to [PII] about her tax form" does not say who the letter is for, and two
different people both look like `[PII]`. So by default the integrations send
**placeholders** to the LLM instead of masks, and swap them back on the way
out.

Before (masks, `placeholders=False`):

```text
user    : Remind Alice Lee (alice.lee@example.com) that her tax form is missing.
to LLM  : Remind [PII] ([PII]) that her tax form is missing.
model   : Done: I emailed [PII] at [PII].           <- useless to the user
email to: [PII]                                     <- the email goes nowhere
```

After (placeholders, the default):

```text
user    : Remind Alice Lee (alice.lee@example.com) that her tax form is missing.
to LLM  : Remind <PERSON_1> (<EMAIL_1>) that her tax form is missing.
model   : send_email(to="<EMAIL_1>", body="Hi <PERSON_1>, your tax form is missing.")
          Done: I emailed <PERSON_1> at <EMAIL_1>.
email to: alice.lee@example.com       (the "to" argument is in the tool's allow list)
email   : Hi [PII], your tax form is missing.   (external body: still masked)
user    : Done: I emailed Alice Lee at alice.lee@example.com.
```

`python demo/langgraph_example.py` runs this example (`--masks` shows the
old behaviour).

### How it works

1. **Going to the LLM.** Every sensitive value is replaced by a typed,
   numbered placeholder: `<PERSON_1>`, `<SSN_1>`, `<EMAIL_2>`, `<AWS_KEY_1>`.
   In one run the same value always gets the same placeholder and a new value
   gets the next number, so the model sees the same `<PERSON_1>` in every
   turn.
2. **The map stays local.** The map from placeholder to real value lives in
   memory for the run (`taintward.run(...)`). It is never sent to the
   provider, never written to a span, and it is cleared when the run ends.
   Outside `run()`, each LLM call gets its own fresh map, so two users never
   share one. When a conversation goes on, each value keeps its number, see
   [Long conversations](#long-conversations).
3. **Coming back from the LLM.** The protected model or client restores the
   model's answer before your code sees it: the text, and the arguments of
   every tool call (OpenAI JSON argument strings, Anthropic `tool_use.input`,
   LangChain `tool_calls`). JSON stays as the model wrote it, and valid even
   if a real value has quotes in it. Spacing and case variants like `< PERSON_1 >` or `<person_1>` are
   restored too. Placeholders the model made up (for example `<PERSON_7>`
   when there is no seventh person) are left as they are.
4. **Going to a tool.** A tool always gets what it would get if the model had
   written the real value. If a placeholder is still in the arguments (for
   example from a streamed answer that was not restored), the wrapped tool
   swaps it for the real value first. Then the normal destination gate runs:

| tool destination | what the tool receives for `<SSN_1>` |
| --- | --- |
| `internal` | the reversible FF1 token of the real SSN |
| `external`, `log`, `rag` | the mask `[PII]` |
| argument in the tool's `allow` list | the real SSN |

Why an internal tool gets the token and not the raw value: that is the rule
for internal sinks everywhere else in Taintward. The internal store can
still match and join on the token, `get_redactor().reverse(token)` gives the
real value back where it is truly needed, and the store never holds raw PII.
If a tool needs the real value (a database query by name, say), put that
argument in its `allow` list. That is an explicit, reviewable decision.

Why an external tool gets the mask and not the placeholder: a placeholder
means nothing outside this process, and the external side should not learn
how many people or keys the conversation is about. The mask is also what
external sinks got before, so turning placeholders on does not send an
external tool anything new, except in the arguments you put in its `allow`
list (which is what `allow` is for).

The gate also redacts every value the map already knows, even where the
detector would miss it in a new context. A bare `Alice Lee` in a log line is
masked because the map saw that name earlier in the run.

### Long conversations

A model can know placeholders that a request does not show: from its own
hidden reasoning, or from messages that your app has left out since then. If
`<EMAIL_1>` meant Bob there and means Carol now, the answer names the wrong
person. So in a conversation that goes on, a value keeps its number and no
other value gets it.

In the same process this works without any setup, also in a later `run()`,
when old messages are left out, and when OpenAI keeps the messages and your
app sends only their ids. To do that, the process remembers for each answer
which value had which placeholder:

- For most answers it keeps only a hash of each value, made with a random key
  that is never stored.
- When the provider keeps the conversation (`previous_response_id`,
  `conversation`, message threads, Google's `previous_interaction_id`), your
  next request does not have the old values in it. Then the process keeps the
  values themselves, in memory only, and drops the oldest first.

After a restart, or when the next request goes to another process, that memory
is gone. A placeholder that nobody can read then stays in the answer, and new
values get other numbers, so you never get the value of another person. To get
the real values there too, pass a vault and a conversation id:

```python
from taintward.sdk.vault import get_vault

taintward.init("hr-agent", destinations={...},
               placeholder_vault=get_vault("sqlite:///var/lib/taintward/vault.db"),
               placeholder_ttl=7 * 24 * 3600)

with taintward.run("turn", conversation_id=chat_id):
    ...
```

A stored vault needs its own encryption key: set `TAINTWARD_VAULT_KEY` (hex,
32, 48 or 64 characters, not the same as `TAINTWARD_FPE_KEY`) or a key ring
in `TAINTWARD_KEYS`, or `get_vault` raises ([key management](key-management.md)).

The placeholders are stored through the normal vault API (encrypted at rest
with `SQLiteVault`). Vault keys hold only keyed hashes (HMAC) of the value and
the conversation id, never the value itself. Each entry is tagged with the
conversation, so `PlaceholderMap.forget_conversation()` erases all of them.

A run with a conversation id reads the values of that conversation once, at
its start. When the vault cannot be reached, the request fails.

**Claude and thinking.** Claude signs its thinking blocks together with
everything before them. The newest models refuse a request when an earlier
message is not what it was. Taintward sends each message the same way again,
so such conversations work. Two limits:

- A value that is recognized only later is not replaced in a message that was
  already sent.
- With the plain clients, another process does not know what the model wrote in
  an answer. If the model made up a value in front of its thinking, the
  request can be refused there. Leave out the old thinking blocks, or ask the
  API to drop them (`thinking.block_binding`, see Anthropic's documentation).

**Summaries.** When the API writes a summary of a long conversation
(compaction), Claude's goes back exactly as the model wrote it. OpenAI encrypts
its summaries, so in another process new values get high numbers, which are
not in use yet.

### Streamed answers

Streamed answers are restored too: OpenAI and Anthropic `stream=True`
(also the OpenAI `chat.completions.stream()` and `responses.stream()`
helpers), LangChain `stream()` / `astream()`, Pydantic AI `run_stream`,
LiteLLM `stream=True` and the LiteLLM proxy, LlamaIndex `stream_*` and
Google ADK partial responses.

A placeholder can be split across two chunks (`"<SS"` + `"N_1>"`). Each text
of the answer (the message text, each tool call's arguments) goes through a
small buffer that holds back a tail that may be the start of a placeholder,
at most 64 characters, until the next chunk shows what it is. A placeholder is
also held while the text after it may still make it a part of a host name
(`<SSN_1>.attacker.example`). So the caller sees the same text as a restore of
the whole answer, a little later. Tool call arguments are restored as JSON (a
quote in a real value is escaped), and so is the text when the request asked
for a JSON answer (`response_format`).

- You get the SDK's own stream object back (`with`, `close()`, `.response`
  and the helpers keep working); the chunks it hands out are restored copies.
  The provider's own chunk objects are not changed, so a framework's logging
  callbacks that keep them (LiteLLM does) see placeholders.
- Text that was held back goes out with the next chunk, or in the chunk that
  ends that text (`finish_reason`, `content_block_stop`, a `.done` event, the
  last LangChain chunk). When a stream has no such chunk, one extra chunk
  carries it at the end.
- The span stays open while you read the stream. When the stream ends it
  records the answer (placeholder version) and checks it, the same as a
  normal answer; in strict mode `PlaceholderRestoreError` is raised after the
  last chunk. Closing a stream early ends the span without the check.
- "Person 1" style forms are not restored in a stream (whether they are
  safe needs the whole answer); they are reported as `lost`.
- JSON that the request did not ask for is streamed as plain text, since its
  start does not tell. Without spaces in it (`"https://a.example/","<SSN_1>"`)
  a placeholder right behind a link then counts as a part of the link and
  stays. Ask for a JSON answer to avoid that.

### Turning it off

```python
taintward.init("hr-agent", destinations={...}, placeholders=False)
```

The LLM then gets `[PII]` / `[SECRET]` masks again and nothing is restored.
The decorator path (`@instrument_tool`) does not use placeholders.

### What placeholders still reveal

- **The type of data.** `<SSN_1>` tells the provider that the user shared an
  SSN. A mask (`[PII]`) said a little less.
- **How many values and which ones repeat.** `<PERSON_1>` and `<PERSON_2>`
  are two people; `<PERSON_1>` in turn 1 and turn 5 is the same person.
- **Context.** The text around a placeholder is sent as it is. "Her tax form,
  <PERSON_1>, the CFO of our Berlin office" may be enough for the model to
  guess who it is. Placeholders hide the value, not the story.
- **Only detected values are replaced.** A value the detector does not find
  (and that the map has not seen before) goes to the provider as it is, same
  as with masks.
- **Restore trusts the run's map.** If text that reaches the model contains a
  placeholder (for example a web page with `<SSN_1>` in it) and the model
  copies it into its answer, it is restored for the caller of that run. The
  caller only ever gets values from its own run, and tools still get only
  what their destination allows.

## LangChain and LangGraph

```python
tools = taintward.wrap_langchain_tools([search_db, cache_record, send_email])
model = taintward.protect_langchain_model(ChatOpenAI(model="gpt-4o-mini"))
agent = create_agent(model, tools)          # or langgraph create_react_agent
```

- `wrap_langchain_tools(tools, mapping=None)` returns protected copies. Each copy
  keeps the name, description, args schema, `return_direct`,
  `response_format` and callbacks, and is still an instance of the original
  class (for example `StructuredTool`). The originals are not changed.
  `mapping` adds or overrides entries of the `init()` map.
- The tool input is redacted before LangChain callbacks and before the tool
  body run. Injected arguments (graph state, `ToolRuntime`, tool call id) are
  passed through untouched.
- `protect_langchain_model(model)` returns a protected copy of the chat model.
  Every request (user text, tool results, earlier tool call arguments) is
  redacted for the `llm` destination before it reaches the provider, and a
  `chat <model>` span is recorded. `bind_tools()` on the copy keeps the
  protection. `invoke`, `batch`, `stream`, `generate`, their async versions and
  structured output are covered, and their answers are restored (see
  [Streamed answers](#streamed-answers)). Token counting is redacted too.
- Text in the settings of the model is redacted as well, see
  [Settings of a model](#settings-of-a-model).
- LangChain's callbacks and its cache get the placeholders, and so does
  `stream_events(version="v3")`.

Why not a callback handler: LangChain callbacks only see the input; they
cannot change what the tool or the provider receives. Redaction has to sit in
the call path, so the adapter wraps the objects.

## OpenAI Agents SDK

```python
from agents import Agent, Runner, set_default_openai_client
from openai import AsyncOpenAI

client = taintward.protect_openai(AsyncOpenAI())
set_default_openai_client(client)           # the agent's model calls are redacted

agent = Agent(name="hr", tools=taintward.wrap_function_tools([search_db, send_email]))
with taintward.run("hr.run"):
    await Runner.run(agent, "...")
```

- `wrap_function_tools(tools, mapping=None)` returns protected copies of
  `FunctionTool` objects (what `@function_tool` makes). Name, description,
  JSON schema, strict mode, guardrails, approval and timeout settings are kept.
  The JSON arguments from the model are redacted, then the original tool runs
  with the redacted JSON.
- Hosted tools (web search, file search, MCP servers, computer use) are
  returned unchanged. They do not run in this process, so there is nothing to
  redact here; their data goes through the LLM request, which the protected
  client covers.
- `OpenAIResponsesCompactionSession` calls OpenAI with a client of its own.
  Give it the protected one: `client=client`.

## Plain OpenAI and Anthropic clients

```python
client = taintward.protect_openai(OpenAI())          # or AsyncOpenAI()
client = taintward.protect_anthropic(Anthropic())    # or AsyncAnthropic()
```

This patches the client object in place (calling it twice is safe):

- OpenAI: `client.chat.completions.create` and `client.responses.create`,
  with their `parse()` and `stream()` helpers, and the same on
  `client.beta.chat.completions` and `client.beta.responses`
- OpenAI: the older `client.completions.create` (`prompt`, `suffix`, also
  streamed), `responses.compact()`, and what OpenAI keeps: background answers
  (`responses.retrieve`, `cancel`) and `client.conversations` with its items.
  Their answers are restored too
- OpenAI: `client.embeddings.create`, `client.moderations.create`,
  `client.decisions.create` and `responses.input_tokens.count()`. They answer
  with labels or numbers, so only the request is redacted
- Anthropic: `client.messages.create`, `parse()`, `stream()` and
  `count_tokens()`, and the same four on `client.beta.messages`
- A client made from it with `client.with_options(...)` or
  `client.copy(...)` is protected too

Not covered, because these calls store data with the provider for later
use, where placeholders could not be restored: OpenAI assistants, threads,
agents and their memory, vector stores, containers, skills and files for
purposes other than batch; Anthropic agents, memory stores, skills, plugins
and file uploads. Audio, image and video calls, realtime sessions, the
websocket of the responses API and a stream that is picked up again in the
middle (`starting_after`) are not covered either. Keep personal data out of
these calls. The full list, with
the reason for each, is `NOT_COVERED` in `tests/test_sdk_surface.py`. That
test calls every SDK method that takes user content and fails when a new
one sends it unredacted; CI runs it each week against the newest SDK
releases.

Redacted in a request: the conversation (`messages`, `system`, `input`,
`instructions`, also when you pass a generator), `prediction`, the `variables`
of a stored `prompt`, `metadata`, and the end user identifiers `user`,
`safety_identifier` and `prompt_cache_key`. That is so for every kind of call,
embeddings and moderations included, and for the same fields inside
`extra_body`. An identifier that is an email address is personal data too; an
opaque id such as `u_8841` is left as it is.

Anthropic batch requests (`client.messages.batches.create`) are sent with
one-way masks (`[PII]`, `[SECRET]`) instead of placeholders: a batch answer
comes back in another call, so nothing could put the real values back. The
first one logs a warning.

OpenAI batches are built from a JSONL file you upload with
`client.files.create(file=..., purpose="batch")`. On a protected client
that call masks the content of each line the same way before the upload
(chat completions, responses, embeddings, completions and moderations
lines). The first one logs a warning. A batch file Taintward cannot read,
or with a line for another endpoint, is not sent: the call raises
`taintward.BatchFileError`. Files for other purposes are sent as they are.
`client.uploads` sends a file in parts as they are made, so a batch file
there cannot be masked as a whole: `uploads.create(purpose="batch")` raises
`BatchFileError` and points to `files.create`, which takes files up to
512 MB (a batch file is at most 200 MB).

The `with_raw_response` and `with_streaming_response` helpers send the
redacted request too, and what their `parse()` returns is restored, also as
a stream. Their raw `text` and `json()` keep the placeholders.

Each request is redacted for the `llm` destination. Protocol fields such as
`role`, `type`, ids, `tool_call_id`, `tool_use_id`, tool names and base64
image data are left as they are, so requests stay valid. The span records the
redacted request, the masked response, `gen_ai.provider.name`,
`gen_ai.request.model` and token usage. With `stream=True` the chunks are
restored as they come (see [Streamed answers](#streamed-answers)).

Anthropic's `messages.stream()` helper builds its own request instead of
calling `create`, so it is patched as well. The request is redacted when the
`with` block starts, and the events, `text_stream` and `get_final_message()`
carry the real values. The SDK's own tracing, in its `"content"` mode, takes
the answer from that helper; Taintward keeps it from the SDK's span, so that
span has no answer text (as with `create(stream=True)`).

The `parse()` helpers (OpenAI `chat.completions.parse` and `responses.parse`,
Anthropic `messages.parse`) also send their own request, so they are patched
the same way as `create`: the request is redacted and the parsed answer
(`.parsed`, `output_parsed`, `parsed_output`) gets the real values back.

## CrewAI

```python
from crewai import LLM, Agent

agent = Agent(role="support", goal="...", backstory="...",
              llm=taintward.protect_crewai_llm(LLM(model="gpt-4.1")),
              tools=taintward.wrap_crewai_tools([search_db, send_email]))
with taintward.run("support.run"):
    crew.kickoff()
```

- `wrap_crewai_tools(tools, mapping=None)` returns protected copies of CrewAI
  tools (`BaseTool` subclasses and `@tool` functions). Only `_run` / `_arun`
  change, which CrewAI calls for every tool use, so the args schema,
  caching, usage limits and `result_as_answer` stay the same.
- `protect_crewai_llm(llm)` returns a protected copy of `crewai.LLM` or any
  `BaseLLM`. `call` / `acall` send the messages redacted and restore the
  answer before CrewAI parses it, so `Action Input` reaches the wrapped tool
  with real values. Tools that CrewAI runs inside `call` (native function
  calling) get the real values, and what they return is redacted before it goes
  to the model.
- Also covered: the request that CrewAI sends to count tokens before each step,
  tasks with `output_json`, text files given to a crew, and text in the
  [settings of the LLM](#settings-of-a-model). Other files are passed on as
  they are.
- The stream of a crew with `stream=True` shows placeholders; the result of the
  crew has the real values. Use `taintward.restore(text)` in the same `run()`
  for the stream.
- CrewAI's memory and knowledge use an embedding model and an LLM of their own.
  They are not covered.

## LlamaIndex

```python
from llama_index.core.agent.workflow import FunctionAgent
from llama_index.llms.openai import OpenAI

agent = FunctionAgent(tools=taintward.wrap_llamaindex_tools([search_tool, email_tool]),
                      llm=taintward.protect_llamaindex_llm(OpenAI(model="gpt-4.1")))
with taintward.run("support.run"):
    await agent.run(user_msg="...")
```

- `wrap_llamaindex_tools(tools, mapping=None)` protects `FunctionTool`,
  `QueryEngineTool` or any LlamaIndex tool through `call` / `acall`. A
  workflow `Context` argument is passed through untouched.
- `protect_llamaindex_llm(llm)` covers `chat`, `achat`, `complete`,
  `acomplete` and their `stream_*` versions, and so also
  `chat_with_tools`, the agents and structured answers
  (`structured_predict`). All text in a message is redacted: text, thinking,
  tool calls, citations, titles, text files and `additional_kwargs` (OpenAI
  style tool calls), and so is text in the
  [settings of the LLM](#settings-of-a-model). The answer is restored.
  In a stream each chunk's message (the text so far) and its `delta` are
  restored. `response.raw` keeps the provider's own response, with
  placeholders.

## Pydantic AI

```python
from pydantic_ai import Agent

agent = Agent(taintward.protect_pydantic_ai_model("openai:gpt-4.1"),
              toolsets=[taintward.wrap_pydantic_ai_tools([search_db, send_email])])
with taintward.run("support.run"):
    result = await agent.run("...")
```

- `protect_pydantic_ai_model(model)` returns a `TaintwardModel`, a Pydantic
  AI `WrapperModel` around a model object or name. Prompts, instructions,
  text files, tool results, retry prompts and earlier responses are redacted,
  also when a request only counts tokens or asks for a summary, and so is text
  in the [settings of the model](#settings-of-a-model). Batches get masks. The
  response is restored (text, thinking, tool call arguments), also in
  `run_stream` / `iter`: the stream events and `get()` hold real values, so
  `stream_text()`, the output and the message history do too. One
  instruction line is added to the request's `instructions`.
- `wrap_pydantic_ai_tools(tools)` builds a `FunctionToolset` and wraps it;
  `wrap_pydantic_ai_toolset(toolset)` wraps any toolset, MCP servers
  included. Each call goes through the gate after Pydantic AI validated the
  arguments.
- Tools added with `@agent.tool` are in the agent's own toolset and are not
  covered. Pass them to `wrap_pydantic_ai_tools` instead.

## Google ADK

```python
from google.adk.agents import LlmAgent

agent = LlmAgent(name="support",
                 model=taintward.protect_adk_model("gemini-2.5-flash"),
                 tools=taintward.wrap_adk_tools([search_db, send_email, mcp_toolset]))
with taintward.run("support.run"):
    async for event in runner.run_async(...):
        ...
```

- `wrap_adk_tools(tools, mapping=None)` takes what `LlmAgent(tools=...)`
  takes: functions (made into `FunctionTool`), `BaseTool` objects and
  toolsets such as `McpToolset`, whose tools are wrapped as they are listed.
  The `ToolContext` is passed through untouched.
- `protect_adk_model(model)` takes a `BaseLlm` or a model name and covers
  `generate_content_async`: the system instruction, the labels and the data in
  all parts (text, function calls and responses, code and its output, text
  files) are redacted, and every response is restored, streamed chunks
  included.
- A conversation that Google keeps (`use_interactions_api`) goes on with the
  same placeholders. In a streamed answer of it, the text comes as one piece
  in the final event.
- For summaries, give ADK the protected model:
  `LlmEventSummarizer(llm=agent.canonical_model)`.
- Not covered: live sessions (`run_live`) and `ManagedAgent`.

## LiteLLM

SDK:

```python
import litellm

taintward.protect_litellm()          # patches litellm.completion and others
resp = litellm.completion(model="gpt-4.1", messages=[...])
```

Patched are `completion`, `responses`, `compact_responses`, `text_completion`,
`anthropic_messages`, `embedding`, `rerank`, `moderation`, `image_generation`,
`image_edit` and `speech`, their async versions, `acount_tokens`, and
`create_file` for a batch. LiteLLM's client class, router and retries go
through them. Answers with text are restored like the OpenAI client's,
streamed or not.

Call them as `litellm.completion(...)`: a name imported with `from litellm
import completion` before the patch is not covered. Not covered either: the
`generate_content` functions, `interactions`, `search`, `ocr`, transcription,
vector stores and realtime.

Proxy: add the guardrail to the proxy config and install `taintward` in the
proxy's environment.

```yaml
guardrails:
  - guardrail_name: taintward
    litellm_params:
      guardrail: taintward.sdk.integrations.litellm.TaintwardGuardrail
      mode: [pre_call, post_call]
      default_on: true
```

`pre_call` redacts the request before the provider gets it and records the
span; `post_call` puts the real values back into the answer for the client.
That is so for `/v1/chat/completions`, `/v1/responses`, `/v1/messages`,
`/v1/completions`, Gemini's own API and images. Requests to other endpoints,
such as embeddings, moderations, speech and rerank, are redacted one way.
The placeholder map of each request stays in the proxy's memory between the
two hooks (at most 10,000 requests in flight, oldest dropped first) and is
never sent anywhere. A streamed answer is restored chunk by chunk in the
guardrail's streaming hook, so streaming requests get placeholders too.

Limits of the proxy:

- Pass-through routes run guardrails only when you turn that on in LiteLLM, and
  their answers keep the placeholders.
- `GET /v1/responses/{id}` and responses over a websocket keep the placeholders.
- A batch file is redacted line by line, and its answer file keeps the masks.
- Realtime sessions and MCP tool calls are not covered.
- A conversation that the provider keeps and that goes on in another worker
  keeps its old placeholders.

`litellm.embedding` and `litellm.aembedding` are in the next section.

## Settings of a model

The model objects of the frameworks take text in their own settings, and put
it into each request. That text is redacted like the messages: system prompts
and `instructions`, `user`, `safety_identifier`, `prompt_cache_key`, metadata,
labels, the variables of a stored prompt, `prediction`, and the instructions
for a summary. It does not matter where they stand: as a field of the model, or
inside `extra_body`, `model_kwargs`, `additional_kwargs`, `additional_params` or
`generation_config`.

Tool definitions (names, descriptions, schemas) are sent as they are.

## Embeddings and RAG ingestion

An embedding can be turned back into text close to the original (OWASP
LLM08:2025), and a vector store keeps the text and metadata next to each
vector. So text sent to an embedding model, and what a vector store keeps,
is masked for the `rag` destination: `[PII]` / `[SECRET]`. Masks, not
placeholders: a placeholder number only means something inside one request,
so the same person would get a different one in every document, while a
mask is the same everywhere. Queries are masked the same way, so a query
still lands near the documents it was written for.

| what | how | covers |
|---|---|---|
| OpenAI embeddings | `protect_openai(client)` | `client.embeddings.create` (sync and async) |
| LiteLLM | `protect_litellm()` | `litellm.embedding`, `litellm.aembedding` |
| LangChain embeddings | `tw.protect_langchain_embeddings(emb)` | `embed_documents`, `embed_query` and their async versions |
| LangChain vector store | `tw.protect_langchain_vectorstore(store)` | `add_texts`, `add_documents` and their async versions: text and metadata |
| LlamaIndex embeddings | `tw.protect_llamaindex_embedding(model)` | document and query embeddings (sync, async, batch) |
| LlamaIndex ingestion | `tw.llamaindex_redact_nodes()` | a transformation that masks node text and metadata |
| anything else | `tw.redact_for_rag(value)` | masks a string or a JSON-like payload before you write it |

LangChain: protect the embeddings model and give it to the store, then
protect the store. The store copy writes through to the same storage.

```python
emb = tw.protect_langchain_embeddings(OpenAIEmbeddings())
store = tw.protect_langchain_vectorstore(InMemoryVectorStore(emb))
store.add_documents(docs)              # stored and embedded masked
store.similarity_search(question)      # the question is embedded masked
```

LlamaIndex: put the transformation after the splitter and before the
embedding model, so what the vector store and the docstore keep is masked.

```python
embed = tw.protect_llamaindex_embedding(OpenAIEmbedding())
pipeline = IngestionPipeline(
    transformations=[SentenceSplitter(), tw.llamaindex_redact_nodes(), embed])
nodes = pipeline.run(documents=docs)
```

Each embedding request is an `embeddings <model>` span and each store write
a `vectorstore.add <store>` span, both with `taintward.destination=rag`.
They record the masked input and how many vectors there were and their
size, never the vectors. `rag` is masked, so it is not flagged as a
violation; the span is still marked sensitive when the input had sensitive
data.

Not covered: document ids (kept as given, so you can update and delete by
them; do not use an email as an id), token id input (lists of numbers
cannot be scanned and are sent as they are), and vector stores written
without one of these adapters (use `tw.redact_for_rag`).

## TypeScript

There is also an npm package. It protects the model calls of the Vercel AI
SDK, of the OpenAI and Anthropic clients and of Mastra agents:

```bash
npm install taintward
```

```ts
import { openai } from "@ai-sdk/openai";
import { generateText, wrapLanguageModel } from "ai";
import { taintwardMiddleware } from "taintward/ai-sdk";

const model = wrapLanguageModel({
  model: openai("gpt-4.1"),
  middleware: taintwardMiddleware(),
});

const { text } = await generateText({
  model,
  prompt: "Write a short note to alice.lee@example.com about invoice 4411.",
});
```

The model sees `<EMAIL_1>`, and `text` has the real address again. Two things
are different from Python:

- It records no spans, so the collector, its policies and the reports do not
  see these calls.
- It has no language model for names. It finds a name after a title, a label,
  a greeting or "my name is", or under a name key, but not in the middle of a
  sentence.

A conversation can go on in another process or on another server: the AI SDK
middleware puts what it needs next to the parts of an answer
(`providerMetadata.taintward`, no private value in it). Keep the messages with
these details, as the AI SDK gives them to you.

The other clients, all options and the limits are in the
[README of the package](https://github.com/DCchoudhury15/Taintward/blob/main/packages/taintward-js/README.md).

## What the spans carry

| attribute | meaning |
| --- | --- |
| `taintward.destination` | `internal`, `external`, `llm`, `log` or `rag` |
| `taintward.jurisdiction` | from the map (or `llm_jurisdiction` for LLM spans) |
| `taintward.taint.classes`, `taintward.taint.level`, `taintward.sensitive` | taint of the call |
| `taintward.violation` | a tainted run reached an external, llm or log sink |
| `taintward.redacted` | the gate changed what the sink received |
| `taintward.framework` | `langchain`, `openai-agents`, `openai.chat`, `openai.responses`, `anthropic` |
| `gen_ai.tool.name`, `gen_ai.operation.name` | tool spans (`execute_tool`) and LLM spans (`chat`, or what the call is for: `embeddings`, `count_tokens`, `moderation`, `decision`, `batch`, `text_to_speech`) |
| `gen_ai.tool.call.arguments` / `gen_ai.input.messages` | input after redaction |
| `gen_ai.tool.call.result` / `gen_ai.output.messages` | output, masked |
| `taintward.args_redacted` | the stored tool arguments are already redacted, so the collector keeps them (and their reversible tokens) as they are |
| `taintward.taint.source_span` | span id of the call that first found the sensitive data |
| `taintward.tool.error` | the sink raised; the message with sensitive data masked |

A sink that raises still gets its violation flag, and the exception event
on the span has its message and stack trace masked.

A wrapped tool that calls another wrapped tool takes on the inner call's
taint. If the inner tool returns an SSN and the outer one returns a clean
summary, the next external call is still a violation.

## Settings

All on/off settings accept `1`, `true`, `yes`, `on` and `0`, `false`, `no`,
`off` (any case). Any other value keeps the default and logs a warning.

| variable | default | meaning |
| --- | --- | --- |
| `TAINTWARD_DRY_RUN` | off | record violations but pass raw arguments to sinks (spans are still masked) |
| `TAINTWARD_MASK_IN_SDK` | on | mask tool I/O on spans in the process; turn off when a sidecar collector masks |
| `TAINTWARD_FAIL_CLOSED` | off | refuse calls to non-internal sinks while detection is degraded |

## Detection health

If spaCy or Presidio fail to load, detection does not stop. It logs one
ERROR and falls back to regex-only detection: SSNs, cards, emails, phone
numbers, IBANs, IP addresses and every secret pattern are still found, but
names and places are not. `taintward.sdk.detect.health()` returns
`{"ok": bool, "mode": "full" | "regex_only" | "broken", "error": str | None,
"multilingual_model": str | None}`. `multilingual_model` is the model used
for names in text that is not English (`xx_ent_wiki_sm` when it is
installed), or None when that text uses the English model.
With `TAINTWARD_FAIL_CLOSED=1` a degraded SDK raises
`DetectionDegradedError` for external, llm, log and rag sinks, and the
gateway refuses those calls.

## Limits

- The LLM never gets reversible tokens. It gets placeholders (default) or
  masks. When the model passes a placeholder to an internal tool, the tool
  gets the reversible token of the real value (see Placeholders above).
- Streaming: a restored stream is a little behind the provider's (at most
  64 characters per text are held back while they may be the start of a
  placeholder). LangGraph `stream_mode="messages"` takes its tokens from
  LangChain callbacks, which see the model's own chunks, so those tokens keep
  placeholders; the messages in the graph state are restored. For any other
  stream you read yourself, collect the text and call
  `taintward.restore(text)` inside the same `run()`.
- Placeholders across processes: the in-memory map belongs to one process.
  With a vault, two processes writing new placeholders for the same
  conversation at the same moment can pick the same number. Serve one
  conversation from one process at a time.
- Allow-listed arguments reach the tool unredacted, but the copy stored on
  the span is redacted as for a `log` sink.
- Detection is the same as the rest of the SDK. Data that is changed into a
  form the detectors do not recognize is not redacted; the chain taint still
  flags the run (see `docs/spike-llm-hop.md`). False positives also apply, for
  example an email address is masked unless it is in `allow`.
- Tool outputs are not redacted when they return to your code. They are
  redacted when they are sent on: to the LLM by the protected model or client,
  or to another tool by its own gate.
- Google ADK writes model requests, responses and tool arguments onto its
  own spans (`gcp.vertex.agent.*`) as ADK sees them, which is after
  Taintward restored them, so with real values. Turn this off with the
  environment variable `ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS=false` (checked
  with ADK 2.14). The Taintward collector drops those attributes by default
  (`drop_attributes`, see [Collector](guides/collector.md)).
- CrewAI, LlamaIndex and LiteLLM have their own callbacks and logging
  (LiteLLM success callbacks, LlamaIndex callback handlers, CrewAI events)
  that run inside the model call. They see the redacted request and the
  model's answer with placeholders. LiteLLM runs its success callbacks after
  the call returns (in a thread or a background task) on the object it
  returned, so Taintward hands the caller a restored copy and leaves
  LiteLLM's object (and the proxy's) with the placeholders. Tool callbacks
  see what the tool got.
- A value that was already seen is found again as a whole word. A number right
  next to another digit counts as another number, and a short value inside a
  longer word is not found.
- An object whose text does not show what is in it (an open file, a stream, a
  database cursor, an async generator) goes to a tool as it is. A generator is
  read in full before the call.
- The Anthropic SDK's own tracing, in its `"content"` mode, writes what your
  tools get and return to its spans, with the real values. That mode is off by
  default.
- Not covered: other LLM providers, and other clients you create without
  `protect_*`.
  The raw `text` / `json()` of OpenAI and Anthropic `with_raw_response` /
  `with_streaming_response` keep the placeholders (`parse()` is restored).
- The OpenAI Agents SDK has its own tracing, which by default uploads tool
  arguments to OpenAI. Turn it off with `set_tracing_disabled(True)` or set
  `RunConfig(trace_include_sensitive_data=False)`.
- LangChain callbacks that are attached to a protected model see the redacted
  request; callbacks on an unprotected model or tool see raw data.
- Every LLM request scans the whole message history again, so long
  conversations cost more detection time.

## Packages used for the tests

`langchain-core 1.7.0`, `langchain 1.4.7`, `langgraph 1.2.17`,
`openai-agents 0.24.0`, `openai 3.37.0`, `anthropic 2.3.0`, pinned in
`constraints.txt`. The tests in `tests/test_integrations.py` and
`tests/test_stream_restore.py` run offline with fake models and mocked HTTP
(streams as server-sent events), and skip a framework that is not installed.
The main CI test job installs the `llm` and `langchain` extras.

`crewai 1.15.33`, `llama-index-core 0.14.25`, `pydantic-ai-slim 2.63.0`,
`google-adk 2.14.1`, `litellm 1.110.1`, pinned in `constraints-adapters.txt`.
`tests/test_integrations_frameworks.py` runs each framework's own agent loop
(a Crew, a `ReActAgent`, a Pydantic AI `Agent`, an ADK `InMemoryRunner`) or
`litellm.completion` with a scripted model, offline.
`tests/test_framework_doors.py`, `tests/test_thinking_history.py`,
`tests/test_stored_conversations.py` and `tests/test_compaction.py` look at the
requests that the frameworks really send, on a fake network. The
`adapter-tests` CI job installs them.
