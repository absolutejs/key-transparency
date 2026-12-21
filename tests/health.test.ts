import { beforeEach, describe, expect, test } from "bun:test";
import {
  createKeyTransparencyClient,
  type KeyTransparencyCertificationReport,
  type KeyTransparencyProvider,
  type KeyTransparencyViewStore,
} from "../src";
import {
  clearKTHealthLog,
  clearKTMonitors,
  createKeyTransparencyHealthChecks,
  type KeyTransparencyHealthCheckName,
  type KeyTransparencyHealthOptions,
} from "../src/health";
import {
  createFixtureProvider,
  createFixtureStore,
  fixtureManifest,
  fixtureNow,
  fixtureView,
} from "./fixture";

const label = { bytes: new TextEncoder().encode("opaque-label") };
const DAY = 86_400_000;

beforeEach(() => {
  clearKTHealthLog();
  clearKTMonitors();
});

const run = async (
  name: KeyTransparencyHealthCheckName,
  options: KeyTransparencyHealthOptions = {},
) => {
  const check = createKeyTransparencyHealthChecks({
    graceMs: 0,
    ...options,
  }).find((entry) => entry.name === name);
  if (!check) throw new Error(`no check ${name}`);
  return check.check();
};

const client = (
  provider: KeyTransparencyProvider = createFixtureProvider(),
  store: KeyTransparencyViewStore = createFixtureStore(),
) => createKeyTransparencyClient({ now: () => fixtureNow, provider, store });

describe("key transparency health", () => {
  test("quiet is never broken; optional checks come with their options", async () => {
    expect(
      createKeyTransparencyHealthChecks().map((check) => check.name),
    ).toEqual(["kt_provider", "kt_store", "kt_verification"]);
    const checks = createKeyTransparencyHealthChecks({
      certifications: [],
      graceMs: 0,
      monitorEveryMs: 60_000,
    });
    expect(checks.map((check) => check.name)).toEqual([
      "kt_provider",
      "kt_store",
      "kt_verification",
      "kt_monitoring",
      "kt_certification",
    ]);
    for (const check of checks) {
      expect((await check.check()).status).toBe("pass");
      expect(check.describe?.source).toBe("@absolutejs/key-transparency");
    }
  });

  test("verified operations pass every check", async () => {
    const instance = client();
    await instance.search({ label });
    await instance.monitorOwner({ labels: [label] });
    for (const name of [
      "kt_provider",
      "kt_store",
      "kt_verification",
    ] as const) {
      const result = await run(name);
      expect(result.status).toBe("pass");
      expect(result.observed?.successes).toBeGreaterThan(0);
    }
  });

  test("a single fork fails verification at once", async () => {
    const instance = client(
      createFixtureProvider({ views: [fixtureView(2), fixtureView(1)] }),
    );
    await instance.search({ label });
    await expect(instance.search({ label })).rejects.toMatchObject({
      code: "fork-detected",
    });
    const result = await run("kt_verification");
    expect(result.status).toBe("fail");
    expect(result.message).toContain("can mean a substituted key");
    expect(JSON.stringify(result)).not.toContain("opaque-label");
  });

  test("evidence that isn't bound fails after repeats", async () => {
    const instance = client(
      createFixtureProvider({
        alterEvidence: (evidence) => ({ ...evidence, providerId: "other" }),
      }),
    );
    await expect(instance.search({ label })).rejects.toThrow();
    expect((await run("kt_verification")).status).toBe("warn");
    for (let attempt = 0; attempt < 2; attempt += 1)
      await expect(instance.search({ label })).rejects.toThrow();
    const result = await run("kt_verification");
    expect(result.status).toBe("fail");
    expect(result.message).toContain("evidence isn't bound");
  });

  test("a concurrent update doesn't count", async () => {
    const backing = createFixtureStore();
    const conflicting: KeyTransparencyViewStore = {
      load: backing.load,
      save: async () => false,
    };
    await expect(
      client(createFixtureProvider(), conflicting).search({ label }),
    ).rejects.toMatchObject({ code: "state-conflict" });
    expect((await run("kt_verification")).observed?.failures).toBe(0);
  });

  test("a provider or store that goes down fails its own check", async () => {
    const down = () => {
      throw new Error("connect ECONNREFUSED");
    };
    const provider: KeyTransparencyProvider = {
      ...createFixtureProvider(),
      search: async () => down(),
    };
    const store: KeyTransparencyViewStore = {
      load: async () => down(),
      save: async () => down(),
    };
    for (let attempt = 0; attempt < 3; attempt += 1) {
      await expect(client(provider).search({ label })).rejects.toThrow();
      await expect(
        client(createFixtureProvider(), store).search({ label }),
      ).rejects.toThrow();
    }
    expect((await run("kt_provider")).status).toBe("fail");
    expect((await run("kt_store")).status).toBe("fail");
    // Our dependencies failing isn't a verification failure.
    expect((await run("kt_verification")).observed?.failures).toBe(0);
  });

  test("monitoring that stops warns", async () => {
    let at = fixtureNow - 3 * 60_000;
    const checks = createKeyTransparencyHealthChecks({
      graceMs: 0,
      monitorEveryMs: 60_000,
      now: () => at,
    });
    const monitoring = checks.find((check) => check.name === "kt_monitoring");
    if (!monitoring) throw new Error("no monitoring check");
    at = fixtureNow;
    expect((await monitoring.check()).message).toContain(
      "No monitoring run has verified in 3 min",
    );
    await createKeyTransparencyClient({
      now: () => at,
      provider: createFixtureProvider(),
      store: createFixtureStore(),
    }).monitorContacts({ labels: [label] });
    expect((await monitoring.check()).status).toBe("pass");
    at += 3 * 60_000;
    const stale = await monitoring.check();
    expect(stale.status).toBe("warn");
    expect(stale.message).toContain("Monitoring last verified 3 min ago");
  });

  test("certification fails when stale and warns ahead", async () => {
    const manifest = fixtureManifest();
    const completedAt = new Date(fixtureNow).toISOString();
    const report: KeyTransparencyCertificationReport = {
      audits: [],
      claims: ["provider-conformance"],
      completedAt,
      contract: 1,
      evidenceDigestSha256: "a".repeat(64),
      implementations: [{ name: "fixture", version: "1.0.0" }],
      protocolRevision: manifest.protocolRevision,
      provider: {
        id: manifest.id,
        packageName: manifest.packageName,
        version: manifest.version,
      },
      runtime: "bun",
      scenarios: ["manifest"],
      suite: "absolutejs-key-transparency-certification/1",
      vectors: [],
    };
    const options = (at: number): KeyTransparencyHealthOptions => ({
      certifications: [
        {
          policy: {
            manifest,
            maximumAgeMs: 90 * DAY,
            requiredClaims: ["provider-conformance"],
            runtime: "bun",
          },
          report,
        },
      ],
      now: () => at,
    });
    expect(
      (await run("kt_certification", options(fixtureNow + DAY))).status,
    ).toBe("pass");
    const soon = await run("kt_certification", options(fixtureNow + 80 * DAY));
    expect(soon.status).toBe("warn");
    expect(soon.message).toBe(
      "Key transparency certification lapses soon: fixture in 10 days",
    );
    const stale = await run("kt_certification", options(fixtureNow + 91 * DAY));
    expect(stale.status).toBe("fail");
    expect(stale.message).toContain("certification is stale");
  });
});
