import test from "node:test";
import assert from "node:assert/strict";
import { chmod, mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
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

test("workspace matching supports exact, one-level, and descendant patterns only", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "security-discovery-workspace-patterns-"));
  try {
    const workspace = path.join(root, "workspace");
    const packagePaths = [
      "exact-member",
      "packages/one",
      "recursive/group/member",
      "unsupported/group/member",
      "outside",
    ];
    for (const packagePath of packagePaths) {
      const directory = path.join(workspace, packagePath);
      await mkdir(directory, { recursive: true });
      await writeFile(path.join(directory, "package.json"), "{}");
      await writeFile(path.join(directory, "package-lock.json"), "{}");
    }
    await mkdir(workspace, { recursive: true });
    await writeFile(path.join(workspace, "package.json"), JSON.stringify({
      private: true,
      workspaces: [
        "exact-member",
        "packages/*",
        "recursive/**",
        "unsupported/*/member",
      ],
    }));
    await writeFile(path.join(workspace, "package-lock.json"), "{}");

    const targets = await discoverPackages(root);
    assert.deepEqual(targets.map((target) => target.path), [
      "workspace",
      "workspace/outside",
      "workspace/unsupported/group/member",
    ]);
  } finally {
    await rm(root, { recursive: true });
  }
});

test("discovery reports packages with missing locks and malformed manifests", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "security-discovery-errors-"));
  try {
    await mkdir(path.join(root, "missing-lock"), { recursive: true });
    await mkdir(path.join(root, "missing-manifest"), { recursive: true });
    await mkdir(path.join(root, "malformed-manifest"), { recursive: true });
    await writeFile(path.join(root, "missing-lock", "package.json"), "{}");
    await writeFile(path.join(root, "missing-manifest", "package-lock.json"), "{}");
    await writeFile(path.join(root, "malformed-manifest", "package.json"), "{");
    await writeFile(path.join(root, "malformed-manifest", "package-lock.json"), "{}");
    const targets = await discoverPackages(root);
    assert.deepEqual(
      targets.map(({ path: packagePath, discoveryError }) => [packagePath, discoveryError]),
      [
        ["malformed-manifest", "invalid-package-json"],
        ["missing-lock", "missing-package-lock"],
        ["missing-manifest", "missing-package-json"],
      ],
    );
    const result = await auditPackage(targets[1]);
    assert.equal(result.success, false);
    assert.equal(result.reason, "missing-package-lock");
    const missingManifest = await auditPackage(targets[2]);
    assert.equal(missingManifest.success, false);
    assert.equal(missingManifest.reason, "missing-package-json");
  } finally {
    await rm(root, { recursive: true });
  }
});

test("parseAuditOutput preserves a vulnerability JSON report with exit code 1", () => {
  const report = {
    vulnerabilities: {
      lodash: {
        severity: "critical",
        via: [{ source: 12345 }],
      },
    },
    metadata: { vulnerabilities: { critical: 1, high: 0, moderate: 0, low: 0 } },
  };
  const parsed = parseAuditOutput(JSON.stringify(report), 1);
  assert.deepEqual(parsed, { success: true, report });
  assert.equal(countVulnerabilities(parsed.report).critical, 1);
  assert.equal(determineStatus([{
    success: true,
    counts: countVulnerabilities(parsed.report),
  }]), "vulnerabilities-found");
});

test("parseAuditOutput accepts a complete zero-vulnerability report", () => {
  const report = {
    auditReportVersion: 2,
    vulnerabilities: {},
    metadata: {
      vulnerabilities: { critical: 0, high: 0, moderate: 0, low: 0 },
    },
  };
  const parsed = parseAuditOutput(JSON.stringify(report), 0);
  assert.deepEqual(parsed, { success: true, report });
  assert.deepEqual(countVulnerabilities(parsed.report), {
    critical: 0,
    high: 0,
    moderate: 0,
    low: 0,
    total: 0,
  });
  assert.equal(determineStatus([{
    success: true,
    counts: countVulnerabilities(parsed.report),
  }]), "passing");
});

test("parseAuditOutput supports legacy npm advisory maps and arrays", () => {
  const reports = [
    {
      advisories: {
        "12345": { id: 12345, severity: "high" },
      },
      metadata: {
        vulnerabilities: { critical: 0, high: 1, moderate: 0, low: 0 },
      },
    },
    {
      advisories: [{ id: 12345, severity: "high" }],
    },
  ];
  for (const report of reports) {
    const parsed = parseAuditOutput(JSON.stringify(report), 1);
    assert.deepEqual(parsed, { success: true, report });
    assert.equal(countVulnerabilities(parsed.report).high, 1);
  }
});

test("parseAuditOutput rejects invalid execution output", () => {
  assert.deepEqual(parseAuditOutput("network error", 2), {
    success: false,
    reason: "npm-audit-output-not-json",
  });
});

test("parseAuditOutput rejects incomplete reports and audit execution errors", () => {
  assert.deepEqual(parseAuditOutput(JSON.stringify({ message: "incomplete" }), 0), {
    success: false,
    reason: "unexpected-npm-audit-output",
  });
  for (const report of [
    { vulnerabilities: {} },
    { vulnerabilities: null },
    { vulnerabilities: [] },
    { vulnerabilities: { lodash: null } },
    { metadata: { vulnerabilities: {} } },
    {
      metadata: {
        vulnerabilities: { critical: 0, high: 0, moderate: 0, low: 0 },
      },
    },
    {
      vulnerabilities: {},
      metadata: { vulnerabilities: { critical: 0, high: 1, moderate: 0, low: 0 } },
    },
    {
      vulnerabilities: {},
      metadata: { vulnerabilities: { critical: 0, high: "0", moderate: 0, low: 0 } },
    },
  ]) {
    assert.deepEqual(parseAuditOutput(JSON.stringify(report), 0), {
      success: false,
      reason: "unexpected-npm-audit-output",
    });
  }
  assert.deepEqual(parseAuditOutput(JSON.stringify({
    vulnerabilities: {},
    metadata: { vulnerabilities: { critical: 0, high: 0, moderate: 0, low: 0 } },
  }), 2), {
    success: false,
    reason: "npm-audit-execution-failed",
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

test("auditPackage classifies invalid-lock npm errors and sanitizes diagnostics", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "security-audit-invalid-lock-"));
  const bin = await mkdtemp(path.join(os.tmpdir(), "security-audit-fake-npm-"));
  const npmPath = path.join(bin, "npm");
  const oldPath = process.env.PATH;
  const errorOutput = JSON.stringify({
    error: {
      code: "ELOCKVERIFY",
      summary: "Authorization: Bearer fake-token",
    },
  });
  try {
    await writeFile(npmPath, `#!/usr/bin/env node\nprocess.stdout.write(${JSON.stringify(errorOutput)});\nprocess.exit(1);\n`);
    await chmod(npmPath, 0o755);
    process.env.PATH = `${bin}${path.delimiter}${oldPath || ""}`;
    const result = await auditPackage({
      path: ".",
      absolutePath: root,
      discoveryError: null,
    });
    assert.equal(result.success, false);
    assert.equal(result.reason, "npm-audit-elockverify");
    assert.equal(result.diagnostic, "Authorization: Bearer [REDACTED]");
    assert.doesNotMatch(result.diagnostic, /fake-token/);
  } finally {
    process.env.PATH = oldPath;
    await rm(root, { recursive: true });
    await rm(bin, { recursive: true });
  }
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

test("failed audits generate schema-v1 partial or scan-failed reports", () => {
  const failure = {
    name: "broken",
    path: "broken",
    success: false,
    reason: "npm-audit-enolock",
    counts: { critical: 0, high: 0, moderate: 0, low: 0, total: 0 },
  };
  const successful = {
    name: "working",
    path: "working",
    success: true,
    counts: { critical: 0, high: 1, moderate: 0, low: 0, total: 1 },
  };
  const metadata = {
    repository: "consumer",
    owner: "owner",
    branch: "test",
    timestamp: "2026-12-06T00:00:00.000Z",
  };
  const failedReport = generateReport({ ...metadata, results: [failure] });
  assert.equal(failedReport.schemaVersion, 1);
  assert.equal(failedReport.status, "scan-failed");
  assert.equal(failedReport.auditedPackageCount, 0);
  assert.equal(failedReport.failedPackageCount, 1);
  assert.equal(failedReport.packageResults[0].reason, "npm-audit-enolock");

  const partialReport = generateReport({ ...metadata, results: [successful, failure] });
  assert.equal(partialReport.schemaVersion, 1);
  assert.equal(partialReport.status, "partial");
  assert.equal(partialReport.auditedPackageCount, 1);
  assert.equal(partialReport.failedPackageCount, 1);
  assert.equal(partialReport.highVulnerabilities, 1);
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
  for (const status of ["scan-failed", "partial"]) {
    const current = {
      status,
      scanTimestampUtc: "2026-12-06T00:00:00.000Z",
      badge: { status, critical: 0, high: 0, moderate: 0, low: 0, lastScanDate: null },
    };
    const merged = mergeGistReport(current, previous);
    assert.equal(merged.badge.status, status);
    assert.equal(merged.badge.critical, 2);
    assert.equal(merged.lastSuccessfulScanTimestamp, "2026-12-01T05:00:00.000Z");
    assert.equal(merged.lastSuccessfulScanDate, "2026-12-01");
  }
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
    assert.doesNotMatch(calls[1].body, /test-token/);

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

test("Gist publishing retries transient errors and stops after the retry limit", async () => {
  const originalFetch = globalThis.fetch;
  let requests = 0;
  globalThis.fetch = async (_url, options = {}) => {
    requests += 1;
    if (requests === 1) {
      return new Response("temporarily unavailable", {
        status: 503,
        headers: { "retry-after": "0" },
      });
    }
    return options.method
      ? Response.json({ files: {} })
      : Response.json({ public: false, files: {} });
  };
  try {
    await publishGist({
      gistId: "test-gist",
      token: "test-token",
      filename: "owner-repository-main.json",
      report: { status: "passing", scanTimestampUtc: "2026-12-06T00:00:00.000Z", badge: {} },
    });
    assert.equal(requests, 3);

    requests = 0;
    globalThis.fetch = async () => {
      requests += 1;
      return new Response("temporarily unavailable", {
        status: 503,
        headers: { "retry-after": "0" },
      });
    };
    await assert.rejects(
      publishGist({
        gistId: "test-gist",
        token: "test-token",
        filename: "owner-repository-main.json",
        report: { status: "passing", scanTimestampUtc: "2026-12-06T00:00:00.000Z", badge: {} },
      }),
      /GitHub Gist API 503/,
    );
    assert.equal(requests, 5);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Gist publishing surfaces non-retryable failures without retrying", async () => {
  const originalFetch = globalThis.fetch;
  const methods = [];
  globalThis.fetch = async (_url, options = {}) => {
    methods.push(options.method || "GET");
    if (!options.method) return Response.json({ public: false, files: {} });
    return new Response("validation failed", { status: 422 });
  };
  try {
    await assert.rejects(
      publishGist({
        gistId: "test-gist",
        token: "test-token",
        filename: "owner-repository-main.json",
        report: { status: "passing", scanTimestampUtc: "2026-12-06T00:00:00.000Z", badge: {} },
      }),
      /GitHub Gist API 422/,
    );
    assert.deepEqual(methods, ["GET", "PATCH"]);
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
