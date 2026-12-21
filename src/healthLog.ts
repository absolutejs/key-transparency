// What key transparency saw while the app ran, for the checks in
// `@absolutejs/key-transparency/health`: calls to the provider and the view
// store, how verification went, and when monitoring last verified.
//
// The log is per process and lives on `globalThis` under a registered symbol,
// so every bundled entry point shares one log. Only call names and outcome
// kinds are kept: never a label, value, log id or tree head.

export type KTHealthSeries = "provider" | "store" | "verify";

export type KTFailureKind =
  | "busy"
  | "conflict"
  | "credentials"
  | "down"
  | "error"
  | "evidence"
  | "fork"
  | "full"
  | "permission"
  | "readonly"
  | "rejected"
  | "schema"
  | "timeout";

export type KTHealthEvent = {
  at: number;
  key: string;
  kind: KTFailureKind | "success";
  ok: boolean;
};

const KT_CODES = {
  "evidence-invalid": "evidence",
  "fork-detected": "fork",
  "state-conflict": "conflict",
} as const satisfies Record<string, KTFailureKind>;

export type KTHealthCounts = { failed: number; ok: number };

type KTHealthLog = {
  counts: Map<string, Map<number, KTHealthCounts>>;
  lastSuccess: Map<string, number>;
  series: Map<KTHealthSeries, KTHealthEvent[]>;
};

const MINUTE = 60_000;
const RETENTION_MS = 60 * MINUTE;
const MAX_EVENTS = 500;
const MAX_KEYS = 1_000;
const SUCCESS_SPACING_MS = 1_000;
const STATE = Symbol.for("@absolutejs/key-transparency/health-log");

const isLog = (value: unknown): value is KTHealthLog =>
  value instanceof Object &&
  Reflect.get(value, "series") instanceof Map &&
  Reflect.get(value, "lastSuccess") instanceof Map;

const sharedLog = () => {
  const existing: unknown = Reflect.get(globalThis, STATE);
  if (isLog(existing)) return existing;
  const fresh: KTHealthLog = {
    counts: new Map(),
    lastSuccess: new Map(),
    series: new Map(),
  };
  Reflect.set(globalThis, STATE, fresh);
  return fresh;
};

const log = sharedLog();

const capped = <Key>(entries: {
  size: number;
  delete: (key: Key) => boolean;
  keys: () => Iterable<Key>;
}) => {
  for (const key of entries.keys()) {
    if (entries.size <= MAX_KEYS) return;
    entries.delete(key);
  }
};

const count = (name: string, added: Partial<KTHealthCounts>, when: number) => {
  let minutes = log.counts.get(name);
  if (!minutes) {
    minutes = new Map();
    log.counts.set(name, minutes);
    capped(log.counts);
  }
  const minute = Math.floor(when / MINUTE) * MINUTE;
  let counts = minutes.get(minute);
  if (!counts) {
    counts = { failed: 0, ok: 0 };
    minutes.set(minute, counts);
    for (const at of minutes.keys())
      if (at < when - RETENTION_MS) minutes.delete(at);
  }
  counts.failed += added.failed ?? 0;
  counts.ok += added.ok ?? 0;
};

const append = (series: KTHealthSeries, event: KTHealthEvent) => {
  const events = log.series.get(series) ?? [];
  events.push(event);
  if (events.length >= MAX_EVENTS * 2) events.splice(0, MAX_EVENTS);
  log.series.set(series, events);
};

/** Success events are spaced a second apart, but the first one after a failure
 *  is always kept: "in a row" must mean nothing worked in between. */
export const recordKTSuccess = (
  series: KTHealthSeries,
  key: string,
  when = Date.now(),
) => {
  const name = `${series}:${key}`;
  count(name, { ok: 1 }, when);
  const last = log.lastSuccess.get(name);
  if (last !== undefined && when - last < SUCCESS_SPACING_MS) return;
  log.lastSuccess.set(name, when);
  capped(log.lastSuccess);
  append(series, { at: when, key, kind: "success", ok: true });
};

export const recordKTProblem = (
  series: KTHealthSeries,
  key: string,
  kind: KTFailureKind,
  when = Date.now(),
) => {
  const name = `${series}:${key}`;
  count(name, { failed: 1 }, when);
  log.lastSuccess.delete(name);
  append(series, { at: when, key, kind, ok: false });
};

const read = (value: unknown, name: string): unknown =>
  value instanceof Object ? Reflect.get(value, name) : undefined;

const MAX_CAUSES = 5;
const causesOf = (error: unknown) => {
  const chain: unknown[] = [];
  for (
    let link = error;
    link instanceof Object &&
    chain.length < MAX_CAUSES &&
    !chain.includes(link);
    link = read(link, "cause")
  )
    chain.push(link);
  return chain;
};

const statusOf = (error: unknown) => {
  for (const name of ["status", "statusCode", "httpStatus"]) {
    const value = Number(read(error, name));
    if (Number.isInteger(value) && value >= 100 && value < 600) return value;
  }
  const nested = Number(read(read(error, "response"), "status"));
  return Number.isInteger(nested) ? nested : Number.NaN;
};

/* Postgres reports a five-character SQLSTATE: in `code` (node-postgres,
 * postgres.js) or `errno` (Bun's SQL). */
const sqlStateOf = (error: unknown) =>
  [read(error, "code"), read(error, "errno")].find(
    (value): value is string =>
      typeof value === "string" && /^[0-9A-Z]{5}$/u.test(value),
  );

const SQL_STATES: ReadonlyArray<[RegExp, KTFailureKind]> = [
  [/^42P01$|^42703$|^42883$/u, "schema"],
  [/^42501$/u, "permission"],
  [/^25006$/u, "readonly"],
  [/^57014$/u, "timeout"],
  [/^53100$/u, "full"],
  [/^53/u, "busy"],
  [/^08|^57P0[123]$/u, "down"],
  [/^40001$|^40P01$/u, "conflict"],
];

const kindOf = (error: unknown): KTFailureKind => {
  const state = sqlStateOf(error);
  const known = state && SQL_STATES.find(([pattern]) => pattern.test(state));
  if (known) return known[1];
  // The package's own errors carry a code.
  if (read(error, "name") === "KeyTransparencyError") {
    const code = read(error, "code");
    if (typeof code === "string" && code in KT_CODES)
      return KT_CODES[code as keyof typeof KT_CODES];
  }
  const text = [
    read(error, "name"),
    read(error, "code"),
    read(error, "message"),
  ]
    .filter((part) => typeof part === "string")
    .join(" ");
  const status = statusOf(error);
  if (
    /TimeoutError|ETIMEDOUT|timed? ?out/iu.test(text) ||
    status === 408 ||
    status === 504
  )
    return "timeout";
  if (
    (status >= 500 && status < 600) ||
    /ECONNREFUSED|ECONNRESET|ENOTFOUND|EAI_AGAIN|EPIPE|fetch failed|unable to connect|Connection terminated|connection closed/iu.test(
      text,
    )
  )
    return "down";
  if (
    status === 401 ||
    status === 403 ||
    /unauthori[sz]ed|forbidden|invalid api key/iu.test(text)
  )
    return "credentials";
  if (status === 429) return "busy";
  if (status >= 400 && status < 500) return "rejected";
  return "error";
};

/** The first cause that says more than "it failed". */
export const ktFailureKind = (error: unknown): KTFailureKind =>
  causesOf(error)
    .map(kindOf)
    .find((kind) => kind !== "error") ?? "error";

export const recordKTFailure = (
  series: KTHealthSeries,
  key: string,
  error: unknown,
) => recordKTProblem(series, key, ktFailureKind(error));

export const ktCounts = (
  series: KTHealthSeries,
  key: string,
  since: number,
) => {
  const total: KTHealthCounts = { failed: 0, ok: 0 };
  for (const [minute, counts] of log.counts.get(`${series}:${key}`) ?? []) {
    if (minute + MINUTE <= since) continue;
    total.failed += counts.failed;
    total.ok += counts.ok;
  }
  return total;
};

export const ktHealthEvents = (series: KTHealthSeries) => {
  const oldest = Date.now() - RETENTION_MS;
  return (log.series.get(series) ?? []).filter((event) => event.at >= oldest);
};

/** Forget everything recorded, for tests. */
export const clearKTHealthLog = () => {
  log.counts.clear();
  log.lastSuccess.clear();
  log.series.clear();
};

const isThenable = (value: unknown): value is PromiseLike<unknown> =>
  value instanceof Object && typeof Reflect.get(value, "then") === "function";

const WATCHED = Symbol.for("@absolutejs/key-transparency/watched");

/**
 * Record every method call on a dependency in a series, keyed by the method.
 * Methods run on the object itself; wrapping twice records once.
 */
export const watchKTCalls = <Target extends object>(
  series: KTHealthSeries,
  target: Target,
): Target => {
  if (Reflect.get(target, WATCHED) === true) return target;
  return new Proxy(target, {
    get: (object, property) => {
      if (property === WATCHED) return true;
      const value: unknown = Reflect.get(object, property, object);
      if (typeof value !== "function" || typeof property !== "string")
        return value;
      return (...args: unknown[]) => {
        let result: unknown;
        try {
          result = Reflect.apply(value, object, args);
        } catch (error) {
          recordKTFailure(series, property, error);
          throw error;
        }
        if (!isThenable(result)) return result;
        return Promise.resolve(result).then(
          (resolved) => {
            recordKTSuccess(series, property);
            return resolved;
          },
          (error: unknown) => {
            recordKTFailure(series, property, error);
            throw error;
          },
        );
      };
    },
  });
};

/**
 * Record how a verified operation went: success, or the key-transparency
 * error it refused with. A dependency throwing is left to that dependency's
 * own series; a configuration mistake is the app's, and a concurrent update
 * is retried from the latest view, so neither counts here.
 */
export const recordKTOutcome = async <Result>(
  series: KTHealthSeries,
  key: string,
  run: () => Promise<Result>,
): Promise<Result> => {
  try {
    const result = await run();
    recordKTSuccess(series, key);
    return result;
  } catch (error) {
    const code = read(error, "code");
    if (
      read(error, "name") === "KeyTransparencyError" &&
      code !== "configuration" &&
      code !== "state-conflict"
    )
      recordKTFailure(series, key, error);
    throw error;
  }
};

const MONITORS = Symbol.for("@absolutejs/key-transparency/monitors");
const monitors = (): Map<string, number> => {
  const existing: unknown = Reflect.get(globalThis, MONITORS);
  if (existing instanceof Map) return existing;
  const created = new Map<string, number>();
  Reflect.set(globalThis, MONITORS, created);
  return created;
};

/** Note a monitoring run that verified, by mode. */
export const markKTMonitor = (mode: "contact" | "owner", at: number) =>
  monitors().set(mode, at);

/** When each monitoring mode last verified. */
export const lastKTMonitors = (): ReadonlyMap<string, number> => monitors();

export const clearKTMonitors = () => monitors().clear();
