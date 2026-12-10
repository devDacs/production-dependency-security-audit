import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {
  auditPackage,
  countVulnerabilities,
  parseAuditOutput,
} from "./audit-packages.mjs";
import { aggregateResults, determineStatus } from "./aggregate-results.mjs";
import { generateReport } from "./generate-report.mjs";
import { mergeGistReport, publishGist } from "./publish-gist.mjs";
import { discoverPackages } from "./discover-packages.mjs";

test("discovery finds independent packages and excludes workspace members", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "security-discovery-"));
  try {
    await mkdir(path.join(root, "packages", "shared"), { recursive: true });
    await mkdir(path.join(root, "client"), { recursive: true });
    await writeFile(path.join(root, "package.json"), JSON.stringify({
      private: true,
      workspaces: ["packages/*"],
    }));
    await writeFile(path.join(root, "package-lock.json"), "{}");
    await writeFile(path.join(root, "packages", "shared", "package.json"), "{}");
    await writeFile(path.join(root, "packages", "shared", "package-lock.json"), "{}");
    await writeFile(path.join(root, "client", "package.json"), "{}");
    await writeFile(path.join(root, "client", "package-lock.json"), "{}");
    const targets = await discoverPackages(root);
    assert.deepEqual(targets.map((target) => target.path), [".", "client"]);
  } finally {
    await rm(root, { recursive: true });
  }
});

test("nested workspaces do not exclude packages outside the workspace root", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "security-discovery-nested-workspace-"));
  try {
    const workspace = path.join(root, "tools", "workspace");
    const member = path.join(workspace, "packages", "shared");
    const independent = path.join(root, "independent");
    await mkdir(member, { recursive: true });
    await mkdir(independent, { recursive: true });
    await writeFile(path.join(workspace, "package.json"), JSON.stringify({
      private: true,
      workspaces: ["packages/*"],
    }));
    await writeFile(path.join(workspace, "package-lock.json"), "{}");
    await writeFile(path.join(member, "package.json"), "{}");
    await writeFile(path.join(member, "package-lock.json"), "{}");
    await writeFile(path.join(independent, "package.json"), "{}");
    await writeFile(path.join(independent, "package-lock.json"), "{}");

    const targets = await discoverPackages(root);
    assert.deepEqual(targets.map((target) => target.path), [
      "independent",
      "tools/workspace",
    ]);
  } finally {
    await rm(root, { recursive: true });
  }
});

test("discovery reports packages with missing locks and malformed manifests", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "security-discovery-errors-"));
  try {
    await mkdir(path.join(root, "missing-lock"), { recursive: true });
    await mkdir(path.join(root, "malformed-manifest"), { recursive: true });
    await writeFile(path.join(root, "missing-lock", "package.json"), "{}");
    await writeFile(path.join(root, "malformed-manifest", "package.json"), "{");
    await writeFile(path.join(root, "malformed-manifest", "package-lock.json"), "{}");
    const targets = await discoverPackages(root);
    assert.deepEqual(
      targets.map(({ path: packagePath, discoveryError }) => [packagePath, discoveryError]),
      [
        ["malformed-manifest", "invalid-package-json"],
        ["missing-lock", "missing-package-lock"],
      ],
    );
    const result = await auditPackage(targets[1]);
    assert.equal(result.success, false);
    assert.equal(result.reason, "missing-package-lock");
  } finally {
    await rm(root, { recursive: true });
  }
});

test("parseAuditOutput preserves a vulnerability JSON report with exit code 1", () => {
  const report = {
    vulnerabilities: {},
    metadata: { vulnerabilities: { critical: 1, high: 0, moderate: 0, low: 0 } },
  };
  assert.deepEqual(
    parseAuditOutput(JSON.stringify(report), 1),
    { success: true, report },
  );
});

test("parseAuditOutput rejects invalid execution output", () => {
  assert.deepEqual(parseAuditOutput("network error", 2), {
    success: false,
    reason: "npm-audit-output-not-json",
  });
});

test("parseAuditOutput reports sanitized npm API errors", () => {
  const parsed = parseAuditOutput(JSON.stringify({
    error: {
      code: "E401\n::warning::injected",
      summary: "Authorization: Bearer secret-value",
    },
  }), 1);
  assert.equal(parsed.success, false);
  assert.equal(parsed.reason, "npm-audit-e401___warning__injected");
  assert.equal(parsed.diagnostic, "Authorization: Bearer [REDACTED]");
});

test("counts deduplicate advisories across package entries", () => {
  const report = {
    vulnerabilities: {
      left: {
        severity: "high",
        via: [{ source: 123, title: "Shared advisory" }],
      },
      right: {
        severity: "high",
        via: [{ source: 123, title: "Shared advisory" }],
      },
    },
  };
  assert.deepEqual(countVulnerabilities(report), {
    critical: 0,
    high: 1,
    moderate: 0,
    low: 0,
    total: 1,
  });
});

test("status is partial or failed until every package audit succeeds", () => {
  const success = { success: true, counts: { critical: 0, high: 0, moderate: 0, low: 0, total: 0 } };
  const failure = { success: false, counts: { critical: 0, high: 0, moderate: 0, low: 0, total: 0 } };
  assert.equal(determineStatus([success, failure]), "partial");
  assert.equal(determineStatus([failure]), "scan-failed");
  assert.equal(determineStatus([]), "scan-failed");
});

test("aggregates repository-wide severity totals", () => {
  const results = [
    { success: true, counts: { critical: 1, high: 2, moderate: 0, low: 3, total: 6 } },
    { success: true, counts: { critical: 0, high: 1, moderate: 2, low: 0, total: 3 } },
  ];
  assert.deepEqual(aggregateResults(results), {
    critical: 1,
    high: 3,
    moderate: 2,
    low: 3,
    total: 9,
  });
});

test("report includes a consistent badge schema", () => {
  const report = generateReport({
    repository: "project-management-4",
    owner: "devDacs",
    branch: "main",
    timestamp: "2026-12-06T00:00:00.000Z",
    results: [
      { name: "client", path: "client", success: true, counts: { critical: 1, high: 0, moderate: 0, low: 0, total: 1 } },
    ],
  });
  assert.equal(report.status, "vulnerabilities-found");
  assert.equal(report.badge.status, "vulnerabilities-found");
  assert.equal(report.criticalVulnerabilities, 1);
});

test("failed reports retain counts and date from the last successful report", () => {
  const previous = {
    content: JSON.stringify({
      status: "passing",
      lastSuccessfulScanTimestamp: "2026-12-01T05:00:00.000Z",
      lastSuccessfulScanDate: "2026-12-01",
      badge: { critical: 2, high: 3, moderate: 4, low: 5 },
      criticalVulnerabilities: 2,
      highVulnerabilities: 3,
      moderateVulnerabilities: 4,
      lowVulnerabilities: 5,
    }),
  };
  const current = {
    status: "scan-failed",
    scanTimestampUtc: "2026-12-06T00:00:00.000Z",
    badge: { status: "scan-failed", critical: 0, high: 0, moderate: 0, low: 0, lastScanDate: null },
  };
  const merged = mergeGistReport(current, previous);
  assert.equal(merged.badge.status, "scan-failed");
  assert.equal(merged.badge.critical, 2);
  assert.equal(merged.lastSuccessfulScanDate, "2026-12-01");
});

test("Gist publishing PATCHes only its report file and requires a Secret Gist", async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (_url, options = {}) => {
    calls.push(options);
    if (!options.method) {
      return Response.json({ public: false, files: {} });
    }
    return Response.json({ files: {} });
  };
  try {
    await publishGist({
      gistId: "test-gist",
      token: "test-token",
      filename: "owner-repository-main.json",
      report: { status: "passing", scanTimestampUtc: "2026-12-06T00:00:00.000Z", badge: {} },
    });
    assert.equal(calls[0].headers["X-GitHub-Api-Version"], "2026-03-10");
    assert.deepEqual(Object.keys(JSON.parse(calls[1].body).files), [
      "owner-repository-main.json",
    ]);

    calls.length = 0;
    globalThis.fetch = async () => Response.json({ public: true, files: {} });
    await assert.rejects(
      publishGist({
        gistId: "test-gist",
        token: "test-token",
        filename: "owner-repository-main.json",
        report: { status: "passing", scanTimestampUtc: "2026-12-06T00:00:00.000Z", badge: {} },
      }),
      /Secret Gist/,
    );

    globalThis.fetch = async () => Response.json({
      public: false,
      truncated: true,
      files: {},
    });
    await assert.rejects(
      publishGist({
        gistId: "test-gist",
        token: "test-token",
        filename: "owner-repository-main.json",
        report: { status: "passing", scanTimestampUtc: "2026-12-06T00:00:00.000Z", badge: {} },
      }),
      /file list is truncated/,
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("concurrent Gist publishing preserves separate consumer report files", async () => {
  const originalFetch = globalThis.fetch;
  const files = new Map();
  globalThis.fetch = async (_url, options = {}) => {
    if (!options.method) {
      return Response.json({
        public: false,
        files: Object.fromEntries(files),
      });
    }
    for (const [filename, file] of Object.entries(JSON.parse(options.body).files)) {
      files.set(filename, { filename, content: file.content });
    }
    return Response.json({ files: {} });
  };
  try {
    await Promise.all([
      publishGist({
        gistId: "test-gist",
        token: "test-token",
        filename: "owner-consumer-one-main.json",
        report: {
          status: "passing",
          scanTimestampUtc: "2026-12-06T00:00:00.000Z",
          badge: {},
        },
      }),
      publishGist({
        gistId: "test-gist",
        token: "test-token",
        filename: "owner-consumer-two-main.json",
        report: {
          status: "passing",
          scanTimestampUtc: "2026-12-06T00:00:00.000Z",
          badge: {},
        },
      }),
    ]);

    assert.deepEqual([...files.keys()].sort(), [
      "owner-consumer-one-main.json",
      "owner-consumer-two-main.json",
    ]);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("invalid existing Gist JSON is not silently overwritten", () => {
  assert.throws(
    () => mergeGistReport({ status: "scan-failed", badge: {} }, { content: "not json" }),
    /not valid JSON/,
  );
});
