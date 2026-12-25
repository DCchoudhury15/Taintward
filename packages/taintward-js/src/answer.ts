// The answer of a model on its way to the application, for the clients and the
// AI SDK: its texts with the real values, and the check of its placeholders.

import {
  PlaceholderRestoreError,
  StreamRestorer,
  mergeReports,
  type PlaceholderMap,
  type RestoreReport,
  type StreamMode,
  type StringKind,
} from "./placeholders.js";
import { keepLeft } from "./history.js";
import { restoreStructure } from "./structure.js";

export interface ReportOptions {
  /** Throw PlaceholderRestoreError when the answer has placeholders that cannot be restored. */
  strict?: boolean;
  /**
   * Called after each answer with the placeholder forms that the model rewrote
   * (repaired), broke (lost) or invented (unknown), and the ones left inside
   * link addresses (blocked). Never values. By default a warning is printed
   * when something could not be restored.
   */
  onReport?: (report: RestoreReport) => void;
}

function defaultReport(r: RestoreReport): void {
  if (r.lost.length || r.unknown.length) {
    console.warn(
      `taintward: model answer has placeholders that could not be restored (lost: ${r.lost.slice(0, 5).join(", ")}; unknown: ${r.unknown.slice(0, 5).join(", ")})`,
    );
  }
  if (r.blocked.length) {
    console.warn(`taintward: placeholders inside link addresses were not restored: ${r.blocked.slice(0, 5).join(", ")}`);
  }
}

/** Tell about placeholders in an answer with these texts that were not copied exactly. */
export function reportOn(
  texts: Iterable<readonly [text: string, kind: StringKind]>,
  map: PlaceholderMap | undefined,
  { strict, onReport = defaultReport }: ReportOptions,
  streamed = false,
): void {
  if (!map || map.isBlank) return;
  const all = [...texts];
  const report = mergeReports(all.map(([s, kind]) => map.diagnoseAs(s, kind, streamed)));
  if (strict && (report.lost.length || report.unknown.length)) throw new PlaceholderRestoreError(report.lost, report.unknown);
  const left = [...report.unknown, ...report.blocked];
  if (left.length) {
    map.reserve(left); // no value gets such a name later
    keepLeft(all.map(([s, kind]) => restored(map, s, kind === "thinking" ? "exact" : kind === "json" ? "json" : "text")), map);
  }
  onReport(report);
}

const restored = (map: PlaceholderMap, text: string, mode: StreamMode): string =>
  mode === "exact" ? map.restoreExact(text) : mode === "json" ? map.restoreJson(text) : map.restoreText(text);

/** The texts of one answer, each restored as a whole or piece by piece. */
export class Pieces {
  /** Each text as the model wrote it so far. */
  readonly raw = new Map<string, [text: string, kind: StringKind]>();
  private readonly restorers = new Map<string, StreamRestorer>();
  private readonly map: PlaceholderMap | undefined; // undefined: there is nothing to restore

  constructor(map: PlaceholderMap | undefined) {
    this.map = map?.size ? map : undefined;
  }

  push(key: string, text: string, mode: StreamMode): string {
    this.add(key, text, mode);
    if (!this.map) return text;
    let r = this.restorers.get(key);
    if (!r) this.restorers.set(key, (r = new StreamRestorer(this.map, mode)));
    return r.push(text);
  }

  /** The held end of a text that is complete. */
  flush(key: string): string {
    return this.restorers.get(key)?.flush() ?? "";
  }

  /** The texts that have one. */
  holding(): string[] {
    return [...this.restorers].filter(([, r]) => r.holding).map(([key]) => key);
  }

  /** A whole text. It counts in place of its pieces, if there were some. */
  text(key: string, text: string, mode: StreamMode): string {
    this.raw.delete(key);
    this.add(key, text, mode);
    return this.map ? restored(this.map, text, mode) : text;
  }

  /** Any other value that does not. */
  whole<T>(value: T, json = false): T {
    return this.map ? (restoreStructure(value, this.map, json) as T) : value;
  }

  private add(key: string, text: string, mode: StreamMode): void {
    this.raw.set(key, [(this.raw.get(key)?.[0] ?? "") + text, mode === "exact" ? "thinking" : mode]);
  }
}
