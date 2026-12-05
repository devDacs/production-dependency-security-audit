import { readFile, writeFile } from "node:fs/promises";
import { aggregateResults, determineStatus } from "./aggregate-results.mjs";

export function generateReport({ repository, owner, branch, timestamp, results }) {
  const counts = aggregateResults(results);
  const status = determineStatus(results);
  const scanned = results.filter((result) => result.success).length;
  const failed = results.filter((result) => !result.success).length;
  return {
    schemaVersion: 1,
    repositoryName: repository,
    repositoryOwner: owner,
    branch,
    scanTimestampUtc: timestamp,
    status,
    overallStatus: status,
    totalVulnerabilities: counts.total,
    criticalVulnerabilities: counts.critical,
    highVulnerabilities: counts.high,
    moderateVulnerabilities: counts.moderate,
    lowVulnerabilities: counts.low,
    auditedPackageCount: scanned,
    failedPackageCount: failed,
    packageResults: results.map((result) => ({
      name: result.name,
      path: result.path,
      success: result.success,
      reason: result.success ? null : result.reason,
      critical: result.counts?.critical || 0,
      high: result.counts?.high || 0,
      moderate: result.counts?.moderate || 0,
      low: result.counts?.low || 0,
      total: result.counts?.total || 0,
    })),
    lastSuccessfulScanTimestamp: null,
    lastSuccessfulScanDate: null,
    badge: {
      status,
      critical: counts.critical,
      high: counts.high,
      moderate: counts.moderate,
      low: counts.low,
      lastScanDate: null,
    },
  };
}

async function main() {
  const [input, output, repository, owner, branch = "main"] = process.argv.slice(2);
  if (!input || !output) throw new Error("Usage: generate-report.mjs <audit.json> <output> <repo> <owner> [branch]");
  const audit = JSON.parse(await readFile(input, "utf8"));
  const report = generateReport({
    repository,
    owner,
    branch,
    timestamp: new Date().toISOString(),
    results: audit.packageResults,
  });
  await writeFile(output, `${JSON.stringify(report, null, 2)}\n`);
}

if (import.meta.url === `file://${process.argv[1]}`) await main();
