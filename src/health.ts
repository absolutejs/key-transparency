/**
 * `@absolutejs/key-transparency/health` — the health checks of key
 * transparency, for `@absolutejs/health`. Each check is described, so a
 * status page can import it. All of them are for the team.
 *
 *   const checker = createHealthChecker({
 *     checks: createKeyTransparencyHealthChecks({ monitorEveryMs: 3_600_000 }),
 *   });
 *
 * Nothing to wire: `createKeyTransparencyClient` records each call to the
 * provider and the view store, how each verified operation went, and when
 * monitoring last verified. A detected fork (a log showing inconsistent or
 * rolled-back views) fails at once: it is the key substitution this package
 * exists to catch. Given `monitorEveryMs`, monitoring that stops is noticed,
 * and given `certifications`, lapsing provider certification is too.
 * Messages name operations and outcome kinds only: never a label, value, log
 * id or tree head.
 */
import type {
  CheckResult,
  HealthCheckDefinition,
  HealthDescription,
  HealthStatus,
} from "@absolutejs/health";
import {
  checkKeyTransparencyCertification,
  type KeyTransparencyCertificationPolicy,
  type KeyTransparencyCertificationReport,
} from "./certification";
import {
  ktCounts,
  ktHealthEvents,
  lastKTMonitors,
  type KTFailureKind,
  type KTHealthEvent,
  type KTHealthSeries,
} from "./healthLog";

export {
  clearKTHealthLog,
  clearKTMonitors,
  type KTHealthEvent,
} from "./healthLog";

export type KeyTransparencyHealthCheckName =
  | "kt_provider"
  | "kt_store"
  | "kt_verification"
  | "kt_monitoring"
  | "kt_certification";

export type KeyTransparencyHealthCertification = {
  readonly report: KeyTransparencyCertificationReport;
  /** The policy the report must meet; `now` comes from the check. */
  readonly policy: Omit<KeyTransparencyCertificationPolicy, "now">;
};

export type KeyTransparencyHealthOptions = {
  /** Suggested status page heading, for checks you make public. */
  group?: string;
  /** The window failures are counted over. Default 15 min. */
  windowMs?: number;
  /** Failures in a row, with no success between, that fail a check. Default 3. */
  failAfter?: number;
  /** After the checks are created, how long a failing check passes (with
   *  `observed.wouldBe`). Default 2 min. */
  graceMs?: number;
  /** How often this process monitors (owner or contacts). Adds
   *  `kt_monitoring`, which warns when none has verified in twice this long. */
  monitorEveryMs?: number;
  /** Provider certification reports to keep checking. Adds
   *  `kt_certification`. */
  certifications?: readonly KeyTransparencyHealthCertification[];
  /** Warn this long before a certification goes stale. Default 30 days. */
  warnWithinMs?: number;
  /** Leave out checks for parts the app doesn't use. */
  exclude?: readonly KeyTransparencyHealthCheckName[];
  /** Per check: change its title, impact, audience, group or summary. */
  describe?: Partial<
    Record<KeyTransparencyHealthCheckName, Partial<HealthDescription>>
  >;
  /** Clock, for tests. */
  now?: () => number;
};

const SOURCE = "@absolutejs/key-transparency";
const MINUTE = 60_000;
const DAY = 86_400_000;
const DEFAULT_WINDOW_MS = 15 * MINUTE;
const DEFAULT_GRACE_MS = 2 * MINUTE;
const DEFAULT_FAIL_AFTER = 3;
const DEFAULT_WARN_WITHIN_MS = 30 * DAY;
/* Half of them failing is broken, even when others get through. */
const BROKEN_SHARE = 0.5;
const ATTEMPTS_TO_JUDGE = 5;

/* A fork, refused credentials or missing tables: one is enough. */
const LASTING: readonly KTHealthEvent["kind"][] = [
  "credentials",
  "fork",
  "schema",
];
const REASONS: Partial<Record<KTFailureKind, string>> = {
  busy: ": it is rate limiting or out of capacity",
  conflict: ": writes keep colliding",
  credentials: ": it refuses the app's credentials",
  down: ": it can't be reached",
  evidence:
    ": the provider's evidence isn't bound to the operation, or is too old (are the clocks in step?)",
  fork: ": a transparency log showed inconsistent or rolled-back views, which can mean a substituted key (or a restored local view store)",
  full: ": it is out of space",
  permission: ": it refuses the app's role",
  readonly: ": it only accepts reads",
  rejected: ": it refuses the request",
  schema: ": its tables are missing or out of date",
  timeout: ": it doesn't answer in time",
};

const verdict = (
  status: HealthStatus,
  message: string,
  observed?: Record<string, unknown>,
): CheckResult => ({ message, status, ...(observed && { observed }) });

const failuresInRow = (events: readonly KTHealthEvent[]) =>
  events.slice(events.findLastIndex((event) => event.ok) + 1);

const plural = (count: number, one: string, many: string) =>
  `${count} ${count === 1 ? one : many}`;
const times = (count: number) => plural(count, "time", "times");

const reason = (events: readonly KTHealthEvent[]) => {
  const [first] = events;
  return first &&
    first.kind !== "success" &&
    events.every((event) => event.kind === first.kind)
    ? (REASONS[first.kind] ?? "")
    : "";
};

const minutes = (ms: number) => `${Math.max(1, Math.round(ms / MINUTE))} min`;
const days = (ms: number) =>
  plural(Math.max(0, Math.ceil(ms / DAY)), "day", "days");

export const createKeyTransparencyHealthChecks = (
  options: KeyTransparencyHealthOptions = {},
) => {
  const now = options.now ?? Date.now;
  const createdAt = now();
  const windowMs = options.windowMs ?? DEFAULT_WINDOW_MS;
  const failAfter = options.failAfter ?? DEFAULT_FAIL_AFTER;
  const graceMs = options.graceMs ?? DEFAULT_GRACE_MS;
  const excluded = new Set(options.exclude ?? []);
  const inWindow = `in the last ${Math.round(windowMs / MINUTE)} min`;

  const graced = (result: CheckResult): CheckResult =>
    result.status !== "pass" && now() - createdAt < graceMs
      ? verdict("pass", `Starting: ${result.message}`, {
          ...result.observed,
          wouldBe: result.status,
        })
      : result;

  const checks: HealthCheckDefinition[] = [];
  const add = (
    name: KeyTransparencyHealthCheckName,
    description: Omit<HealthDescription, "impact"> &
      Partial<Pick<HealthDescription, "impact">>,
    check: () => CheckResult | Promise<CheckResult>,
  ) => {
    if (excluded.has(name)) return;
    const audience =
      options.describe?.[name]?.audience ?? description.audience ?? "team";
    checks.push({
      check: async () => graced(await check()),
      describe: {
        impact: "degraded",
        ...(options.group && audience === "public" && { group: options.group }),
        ...description,
        ...options.describe?.[name],
        audience,
        source: SOURCE,
      },
      kind: "readiness",
      name,
    });
  };

  /* Each part is judged by itself, so one that always fails can't hide behind
   * the others. */
  const judge = (
    series: KTHealthSeries,
    words: { failed: string; working: string },
    settings: { quiet?: KTFailureKind; share?: number } = {},
  ) => {
    const since = now() - windowMs;
    const tolerated = settings.share ?? 0;
    const events = ktHealthEvents(series).filter((event) => event.at >= since);
    const byPart = Map.groupBy(events, (event) => event.key);
    const parts = [...byPart].map(([key, own]) => {
      const counts = ktCounts(series, key, since);
      return {
        counts,
        failures: own.filter((event) => !event.ok),
        key,
        row: failuresInRow(own),
        share: counts.failed / Math.max(1, counts.failed + counts.ok),
      };
    });
    const worst = parts.toSorted((a, b) => b.row.length - a.row.length);
    const observed = {
      failing: parts
        .filter((part) => part.failures.length > 0)
        .map((part) => part.key),
      failures: parts.reduce((sum, part) => sum + part.counts.failed, 0),
      failuresInRow: worst[0]?.row.length ?? 0,
      successes: parts.reduce((sum, part) => sum + part.counts.ok, 0),
      windowMs,
    };
    const stays = worst.find(({ row }) => {
      const last = row.at(-1);
      return last !== undefined && LASTING.includes(last.kind);
    });
    if (stays)
      return verdict(
        "fail",
        `${words.failed}${reason(stays.row.slice(-1))}`,
        observed,
      );
    const [longest] = worst;
    if (longest && longest.row.length >= failAfter)
      return verdict(
        "fail",
        `${words.failed} ${times(longest.row.length)} in a row${reason(longest.row)}`,
        observed,
      );
    const message = (part: (typeof parts)[number]) =>
      `${words.failed} ${times(part.counts.failed)} ${inWindow}${reason(part.failures)}`;
    const broken = parts.find(
      ({ counts, share }) =>
        counts.failed + counts.ok >= ATTEMPTS_TO_JUDGE && share >= BROKEN_SHARE,
    );
    if (broken) return verdict("fail", message(broken), observed);
    // A quiet kind only counts in a row or as a broken share: anyone can
    // send one forged request.
    const some = parts.find(
      ({ failures, share }) =>
        failures.some((event) => event.kind !== settings.quiet) &&
        share >= tolerated,
    );
    if (some) return verdict("warn", message(some), observed);
    return verdict("pass", words.working, observed);
  };

  /* Monitoring on the app's schedule: none verifying in two rounds warns,
   * since ghost devices go unnoticed until it runs again. */
  const monitoring = (everyMs: number): CheckResult => {
    const finished = [...lastKTMonitors().values()];
    const last = finished.length === 0 ? undefined : Math.max(...finished);
    const since = now() - (last ?? createdAt);
    const observed = { sinceLastMonitor: since };
    if (since <= 2 * everyMs)
      return verdict(
        "pass",
        last === undefined
          ? "Waiting for the first monitoring run"
          : "Monitoring verifies",
        observed,
      );
    return verdict(
      "warn",
      last === undefined
        ? `No monitoring run has verified in ${minutes(since)}, so substituted keys would go unnoticed (does this process monitor?)`
        : `Monitoring last verified ${minutes(since)} ago, so substituted keys would go unnoticed until it runs`,
      observed,
    );
  };

  const certification = (
    entries: readonly KeyTransparencyHealthCertification[],
  ): CheckResult => {
    const warnWithinMs = options.warnWithinMs ?? DEFAULT_WARN_WITHIN_MS;
    const at = now();
    const failing: string[] = [];
    const lapsing: string[] = [];
    for (const { policy, report } of entries) {
      const id = policy.manifest.id;
      try {
        const result = checkKeyTransparencyCertification(report, {
          ...policy,
          now: new Date(at),
        });
        if (!result.passed) {
          failing.push(`${id}: ${result.issues.join(", ")}`);
          continue;
        }
      } catch (error) {
        failing.push(
          `${id}: ${error instanceof Error ? error.message : "the report is invalid"}`,
        );
        continue;
      }
      const remaining =
        new Date(report.completedAt).getTime() + policy.maximumAgeMs - at;
      if (remaining <= warnWithinMs)
        lapsing.push(`${id} in ${days(remaining)}`);
    }
    const observed = {
      certified: entries.length - failing.length,
      failing: failing.length,
      lapsing: lapsing.length,
    };
    if (failing.length > 0)
      return verdict(
        "fail",
        `Key transparency certification no longer holds for ${failing.join("; ")}`,
        observed,
      );
    if (lapsing.length > 0)
      return verdict(
        "warn",
        `Key transparency certification lapses soon: ${lapsing.join(", ")}`,
        observed,
      );
    return verdict("pass", "Every provider's certification holds", observed);
  };

  add(
    "kt_provider",
    {
      impact: "partial_outage",
      summary:
        "The key-transparency provider fails, so keys can't be looked up, published or monitored. Refused credentials fail at once.",
      title: "Key transparency provider",
    },
    () =>
      judge("provider", {
        failed: "Calling the key-transparency provider failed",
        working: "The key-transparency provider answers",
      }),
  );

  add(
    "kt_store",
    {
      impact: "partial_outage",
      summary:
        "The view store fails, so verified tree views can't be kept and rollback protection stops. Missing tables fail at once.",
      title: "Key transparency view store",
    },
    () =>
      judge("store", {
        failed: "The view store failed",
        working: "The view store answers",
      }),
  );

  add(
    "kt_verification",
    {
      impact: "partial_outage",
      summary:
        "Verification fails: a log showed inconsistent or rolled-back views (fails at once, it can mean a substituted key), or the provider's evidence isn't bound to the operation. Concurrent updates don't count.",
      title: "Key verification",
    },
    () =>
      judge("verify", {
        failed: "Verifying keys failed",
        working: "Keys verify",
      }),
  );

  const everyMs = options.monitorEveryMs;
  if (everyMs !== undefined)
    add(
      "kt_monitoring",
      {
        summary:
          "No owner or contact monitoring has verified in twice its interval, so substituted keys and ghost devices would go unnoticed.",
        title: "Key monitoring",
      },
      () => monitoring(everyMs),
    );

  const entries = options.certifications;
  if (entries !== undefined)
    add(
      "kt_certification",
      {
        summary:
          "A provider's certification no longer holds: the report went stale, or the running release, protocol revision or runtime isn't the certified one. Warns ahead of time.",
        title: "Key transparency certification",
      },
      () => certification(entries),
    );

  return checks;
};
