// What is text for a model in a request, and what belongs to the protocol.
//
// Same lists as the Python SDK (taintward/sdk/integrations/_payload.py).

import { leafText } from "./detect/index.js";
import { isJsonField, isThinking, type PlaceholderMap, type Placeholders } from "./placeholders.js";
import { SEALED_KEYS, redactItemData, redactPayload, redactString, wholeWalk } from "./redact.js";

// Protocol keys. Their value is protocol data when it is a plain value
// ("role": "user", "id": "call_1", "data": "<base64>"), never user content.
export const LEAF = new Set([
  "role", "type", "id", "call_id", "tool_call_id", "tool_use_id", "name", "model", "signature",
  "media_type", "data", "base64", "file_id", "status", "index", "finish_reason", "stop_reason", "mime_type",
  "mimeType", "detail", "format", ...SEALED_KEYS,
]);
// Protocol keys whose whole value is kept, also when it is an object or an array.
export const OPAQUE = new Set(["cache_control", "image_url", "input_audio", "file_data", "response_format", "tool_choice"]);
// Keys that hold free data when their value is an object: the arguments of an
// earlier tool call and structured tool results. Inside them every key is the
// application's own ("name", "id", "data" are fields of a customer record
// there, not protocol), so nothing in them is skipped.
export const FREE = new Set([
  "input", "args", "arguments", "response", "output", "result", "parsed", "content", "artifact",
  "structured_content", "structuredContent",
  // request fields that are the application's own data
  "variables", "metadata",
]);
// Every key that is kept as it is (not redacted as data).
const STRUCTURAL = new Set([...LEAF, ...OPAQUE, "source"]);
// The values of "role" and "type" that mark a protocol part or message
// (OpenAI chat and responses, Anthropic, LangChain, the AI SDK). In a list
// under a free key, an object whose role or type is anything else is the
// application's own record ({ role: "manager", name, id }), and all of it is
// redacted. A part type missing here is therefore redacted in full too: only
// values that look like personal data change in it.
const PART_ROLES = new Set([
  "ai", "assistant", "chat", "developer", "function", "human", "model", "system", "tool", "user",
]);
const PART_TYPES = new Set([
  "AIMessageChunk", "HumanMessageChunk", "additional_tools", "advisor_tool_result", "ai", "apply_patch_call", "apply_patch_call_output", "audio",
  "bash_code_execution_tool_result", "browser_state", "chat", "citation", "code_execution_tool_result",
  "code_interpreter_call", "compaction", "compaction_trigger", "computer_call", "computer_call_output", "configuration_update", "container_upload",
  "custom_tool_call", "custom_tool_call_output", "document", "file", "file_search_call", "function",
  "function_call", "function_call_output", "human", "image", "image_generation_call", "image_url",
  "input_audio", "input_file", "input_image", "input_text", "invalid_tool_call", "item_reference",
  "local_shell_call", "local_shell_call_output", "mcp_approval_request", "mcp_approval_response", "mcp_call",
  "mcp_list_tools", "mcp_tool_listing", "mcp_tool_result", "mcp_tool_use", "message", "non_standard", "output_text", "program_output", "reasoning",
  "reasoning_text", "redacted-reasoning", "redacted_thinking", "refusal", "search_result", "server_tool_call",
  "server_tool_result", "server_tool_use", "shell_call", "shell_call_output", "source", "summary_text",
  "system", "text", "text-plain", "text_editor_code_execution_tool_result", "thinking", "tool",
  "tool_addition", "tool_removal", "tool_search_call", "tool_search_output", "tool-approval-request", "tool-approval-response", "tool-call", "tool-result", "tool_call",
  "tool_call_chunk", "tool_reference", "tool_result", "tool_search_tool_result", "tool_use", "video",
  "web_fetch_tool_result", "web_search_call", "web_search_tool_result",
]);

export function isObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

/**
 * `value` the way JSON.stringify reads it, which makes the request of it: a
 * URL is a string, and an object with a `toJSON` says itself what it consists
 * of. The same object if there is nothing like that in it.
 */
export function asJson(value: unknown, key = ""): unknown {
  if (value === null || (typeof value !== "object" && typeof value !== "function") || ArrayBuffer.isView(value)) return value;
  const { toJSON } = value as { toJSON?: unknown };
  const json: unknown = typeof toJSON === "function" ? toJSON.call(value, key) : value;
  if (json instanceof String || json instanceof Number || json instanceof Boolean) return json.valueOf();
  if (json === null || typeof json !== "object" || ArrayBuffer.isView(json)) return json;
  let out: Record<string, unknown> | unknown[] | undefined;
  for (const [k, v] of Object.entries(json)) {
    const read = asJson(v, k);
    if (read === v) continue;
    out ??= Array.isArray(json) ? [...json] : { ...json };
    (out as Record<string, unknown>)[k] = read;
  }
  return out ?? json;
}

const TEXT_FILES = new Set([
  "application/json", "application/jsonl", "application/x-ndjson", "application/xml", "application/yaml",
  "application/x-yaml", "application/toml", "application/csv", "application/sql", "application/javascript",
  "application/x-javascript", "application/typescript", "application/x-sh", "application/x-python",
]);

/** Is a file of this media type text (text/csv, JSON, ...)? */
export function isTextFile(mime: unknown): boolean {
  const kind = String(mime ?? "").split(";")[0]!.trim().toLowerCase();
  return kind.startsWith("text/") || TEXT_FILES.has(kind) || /\+(?:json|xml|yaml)$/.test(kind);
}

function isUtf8(data: Uint8Array): boolean {
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(data);
    return true;
  } catch {
    return false;
  }
}

/**
 * `fn` on the text of a text file. What is not UTF-8 is read as UTF-16 if it
 * starts with that mark, else as Latin-1, which takes every byte.
 */
export function mapTextFile(data: Uint8Array, fn: (text: string) => string): Uint8Array {
  const bytes = Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  const mark = data.length > 1 ? data[0]! * 256 + data[1]! : 0;
  const wide = mark === 0xfffe || mark === 0xfeff; // neither is UTF-8
  const encoding = wide ? "utf16le" : isUtf8(data) ? "utf8" : "latin1";
  const swapped = (b: Buffer) => (wide && mark === 0xfeff ? Buffer.from(b.subarray(0, b.length & ~1)).swap16() : b);
  const text = swapped(bytes).toString(encoding);
  const out = fn(text);
  if (out === text) return data;
  // Latin-1 cannot hold every value that is put in.
  return Uint8Array.from(encoding === "latin1" && /[^\x00-\xff]/.test(out) ? Buffer.from(out) : swapped(Buffer.from(out, encoding)));
}

/** mapTextFile for a file given as base64. What is not base64, or is no text when decoded, is read as the text itself. */
export function mapBase64(data: string, fn: (text: string) => string): string {
  if (!/^[A-Za-z0-9+/\r\n]*={0,2}\s*$/.test(data) || data.replace(/[\s=]/g, "").length % 4 === 1) return fn(data);
  const raw = Buffer.from(data, "base64");
  const out = mapTextFile(raw, fn);
  if (out !== raw) return Buffer.from(out).toString("base64");
  return isUtf8(raw) ? data : fn(data);
}

const asText = (map: Placeholders | undefined) => (text: string) => redactString(text, "llm", { placeholders: map });

/** A text file in a data: URL is read like text. Any other file, and an address, is kept. */
function redactDataUrl(url: unknown, map: Placeholders | undefined): unknown {
  const [, head, mime, body] = (typeof url === "string" && /^(data:([^,]*);base64,)([^]*)$/i.exec(url)) || [];
  return body !== undefined && isTextFile(mime) ? head + mapBase64(body, asText(map)) : url;
}

/** An Anthropic image or document `source`: url, file_id and base64 data are kept, text is content. */
function redactSource(value: unknown, map: Placeholders | undefined): unknown {
  if (!isObject(value)) return redactNode(value, map, "source");
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value)) {
    out[k] =
      k === "data" && value.type === "text"
        ? redactPayload(v, "llm", { placeholders: map })
        : k === "content"
          ? redactNode(v, map, k)
          : v;
  }
  return out;
}

/** The value of one key of a protocol object. */
function redactItem(k: string, v: unknown, map: Placeholders | undefined): unknown {
  if (OPAQUE.has(k)) return k === "file_data" ? redactDataUrl(v, map) : v;
  if (k === "source") return redactSource(v, map);
  const container = v !== null && typeof v === "object";
  // A protocol value is a string or a number. An object or an array under
  // one of these names is the application's data.
  if (LEAF.has(k)) return container ? redactPayload(v, "llm", { placeholders: map }) : v;
  if (FREE.has(k) && isObject(v)) return (k === "content" ? redactItemData : redactPayload)(v, "llm", { placeholders: map });
  if (FREE.has(k) && Array.isArray(v)) {
    // A list here is either protocol parts ([{ type: "text", ... }],
    // [{ role: "user", ... }]) or the application's own records (a tool
    // result given as a list of rows). A record has neither marker, and in
    // it "name" and "id" are data.
    return v.map((x) => (isRecord(x) ? redactItemData(x, "llm", { placeholders: map }) : redactNode(x, map, k)));
  }
  return redactNode(v, map, k);
}

/** An object that is not a protocol part: its `type` is not a part type and its `role` is not a message role. */
export function isRecord(x: unknown): boolean {
  if (!isObject(x)) return false;
  return !((typeof x.type === "string" && PART_TYPES.has(x.type)) || (typeof x.role === "string" && PART_ROLES.has(x.role)));
}

/**
 * Redact content, leave protocol fields alone. Protocol fields are skipped
 * only where the protocol puts them: a plain value under a protocol key and
 * the few whole values in OPAQUE. The arguments of an earlier tool call and
 * structured tool results are redacted in full.
 */
export function redactStructure(value: unknown, map: Placeholders | undefined): unknown {
  return wholeWalk(() => {
    map?.reserve(value); // before any value gets a name
    return redactNode(value, map, "");
  });
}

function redactNode(value: unknown, map: Placeholders | undefined, key: string): unknown {
  const text = leafText(value);
  if (text !== null) {
    const out = redactString(text, "llm", { placeholders: map, key });
    return out === text ? value : out; // a number stays one
  }
  if (Array.isArray(value)) return value.map((v) => redactNode(v, map, key));
  if (!isObject(value)) return value;
  // A content part with a text file in it, the way LangChain writes it.
  const file = isTextFile(value.mime_type ?? value.media_type ?? value.mimeType);
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value)) {
    const name = STRUCTURAL.has(k) ? k : redactString(k, "llm", { placeholders: map });
    out[name] =
      file && typeof v === "string" && (k === "data" || k === "base64") ? mapBase64(v, asText(map)) : redactItem(k, v, map);
  }
  return out;
}

// Fields of a request with the application's own data as a whole: no key in
// them is a protocol key ({ name, id } is a customer record).
const DATA_FIELDS = new Set(["metadata", "request_metadata", "labels"]);
// Settings, and the only key in each that holds text of the application.
const TEXT_IN: Record<string, string> = {
  compaction: "instructions", // for a summary of the conversation
  context_management: "instructions",
  safeguards: "classifierContext", // the AI SDK
  environment: "content", // the AI SDK: a file for the sandbox of an agent
};

/** A field of a request that is no part of the conversation. */
export function redactField(name: string, value: unknown, map: Placeholders | undefined): unknown {
  if (DATA_FIELDS.has(name) && isObject(value)) return redactPayload(value, "llm", { placeholders: map });
  const only = Object.hasOwn(TEXT_IN, name) ? TEXT_IN[name] : undefined;
  return only ? redactOnly(only, value, map) : redactStructure(value, map);
}

function redactOnly(key: string, value: unknown, map: Placeholders | undefined): unknown {
  if (Array.isArray(value)) return value.map((v) => redactOnly(key, v, map));
  if (!isObject(value)) return value;
  return Object.fromEntries(
    Object.entries(value).map(([k, v]) => [k, k === key ? redactPayload(v, "llm", { placeholders: map }) : redactOnly(key, v, map)]),
  );
}

/**
 * A copy of an answer of the provider with the real values in it. In tool call
 * arguments they are JSON-escaped, and with `json` (the request asked for a
 * JSON answer) in its text, too. A text that the provider signs gets only what
 * redaction can put back exactly.
 */
export function restoreStructure(value: unknown, map: PlaceholderMap, json = false): unknown {
  try {
    return restoreNode(value, map, json, "", undefined, false);
  } catch (e) {
    if (e instanceof RangeError) return value; // nested too deep to walk: with its placeholders
    throw e;
  }
}

/** `free`: inside tool arguments or a structured result, where no key is a protocol key. */
function restoreNode(v: unknown, map: PlaceholderMap, json: boolean, key: string, type: unknown, free: boolean): unknown {
  if (typeof v === "string") {
    if (isThinking(type, key)) return map.restoreExact(v);
    return isJsonField(key, json) ? map.restoreJson(v) : map.restoreText(v);
  }
  // A record in a list under a data key is the application's data, as in redactItem.
  if (Array.isArray(v)) return v.map((x) => restoreNode(x, map, json, key, undefined, free || (FREE.has(key) && isRecord(x))));
  if (!isObject(v)) return v;
  const out: Record<string, unknown> = Object.create(Object.getPrototypeOf(v));
  for (const [k, x] of Object.entries(v)) {
    const container = x !== null && typeof x === "object";
    if (free) out[k] = restoreNode(x, map, json, k, undefined, true);
    // Only a plain protocol value is skipped: an object under "input" or
    // "data" holds placeholders the caller needs back.
    else if (OPAQUE.has(k) || (LEAF.has(k) && !container)) out[k] = x;
    else out[k] = restoreNode(x, map, json, k, v.type, (LEAF.has(k) && container) || (FREE.has(k) && isObject(x)));
  }
  return free ? map.restoreKeys(out) : out;
}
