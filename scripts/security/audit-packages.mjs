import { spawn } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";

const SEVERITY_LEVELS = ["critical", "high", "moderate", "low"];
const AUDIT_SEVERITIES = ["info", ...SEVERITY_LEVELS];

export function parseAuditOutput(stdout, exitCode) {
  let report;
  try {
    report = JSON.parse(stdout);
  } catch {
    return { success: false, reason: "npm-audit-output-not-json" };
  }

  if (!isAuditResult(report)) {
    if (report?.error?.code) {
      const code = String(report.error.code)
        .toLowerCase()
        .replace(/[^a-z0-9_-]/g, "_")
        .slice(0, 80) || "unknown";
      return {
        success: false,
        reason: `npm-audit-${code}`,
        diagnostic: sanitizeDiagnostic(report.error.summary || report.error.detail),
      };
    }
    return { success: false, reason: "unexpected-npm-audit-output" };
  }
  if (exitCode > 1) {
    return { success: false, reason: "npm-audit-execution-failed" };
  }
  return { success: true, report };
}

function isAuditResult(report) {
  if (!isRecord(report) || report.error?.code) return false;

  const hasVulnerabilities = Object.hasOwn(report, "vulnerabilities");
  const hasAdvisories = Object.hasOwn(report, "advisories");
  if (!hasVulnerabilities && !hasAdvisories) return false;
  if (hasVulnerabilities && !isVulnerabilityMap(report.vulnerabilities)) return false;
  if (hasAdvisories && !isAdvisoryListOrMap(report.advisories)) return false;

  const metadataHasVulnerabilities =
    isRecord(report.metadata) && Object.hasOwn(report.metadata, "vulnerabilities");
  const totals = metadataHasVulnerabilities
    ? report.metadata.vulnerabilities
    : null;
  const hasValidTotals = isVulnerabilityTotals(totals);
  if (metadataHasVulnerabilities && !hasValidTotals) return false;

  const vulnerabilityCount = hasVulnerabilities
    ? Object.keys(report.vulnerabilities).length
    : 0;
  const advisoryCount = hasAdvisories
    ? Object.keys(report.advisories).length
    : 0;
  const advisoryArray = hasAdvisories && Array.isArray(report.advisories);
  const advisoryMap = hasAdvisories && isRecord(report.advisories);
  const hasDetailedEntries = vulnerabilityCount > 0 || advisoryCount > 0;

  if (advisoryMap && advisoryCount > 0 && !hasValidTotals) return false;
  if (
    hasValidTotals &&
    totalVulnerabilities(totals) > 0 &&
    !hasDetailedEntries &&
    ((hasVulnerabilities && vulnerabilityCount === 0) ||
      (hasAdvisories && advisoryCount === 0))
  ) {
    return false;
  }

  return vulnerabilityCount > 0 ||
    (advisoryArray && advisoryCount > 0) ||
    hasValidTotals;
}

function isVulnerabilityMap(value) {
  return isRecord(value) &&
    Object.values(value).every((vulnerability) =>
      isRecord(vulnerability) && AUDIT_SEVERITIES.includes(vulnerability.severity));
}

function isAdvisoryListOrMap(value) {
  if (Array.isArray(value)) {
    return value.every((advisory) =>
      isRecord(advisory) && AUDIT_SEVERITIES.includes(advisory.severity));
  }
  return isRecord(value) &&
    Object.values(value).every((advisory) =>
      isRecord(advisory) && AUDIT_SEVERITIES.includes(advisory.severity));
}

function isVulnerabilityTotals(value) {
  return isRecord(value) &&
    SEVERITY_LEVELS.every((severity) =>
      Number.isInteger(value[severity]) && value[severity] >= 0);
}

function totalVulnerabilities(totals) {
  return SEVERITY_LEVELS.reduce((total, severity) => total + totals[severity], 0);
}

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function countVulnerabilities(report) {
  const counts = { critical: 0, high: 0, moderate: 0, low: 0, total: 0 };
  const keys = new Set();

  if (report?.vulnerabilities && typeof report.vulnerabilities === "object") {
    for (const [name, vulnerability] of Object.entries(report.vulnerabilities)) {
      const severity = String(vulnerability.severity || "").toLowerCase();
      if (!["critical", "high", "moderate", "low"].includes(severity)) continue;
      const vias = Array.isArray(vulnerability.via) ? vulnerability.via : [];
      const advisoryIds = vias
        .filter((via) => typeof via === "object" && via.source != null)
        .map((via) => String(via.source));
      if (advisoryIds.length) {
        for (const id of advisoryIds) keys.add(`advisory:${id}`);
      } else {
        keys.add(`package:${name}:${severity}`);
      }
    }
  } else if (Array.isArray(report?.advisories)) {
    for (const advisory of report.advisories) {
      const severity = String(advisory.severity || "").toLowerCase();
      if (!["critical", "high", "moderate", "low"].includes(severity)) continue;
      keys.add(`advisory:${advisory.id ?? advisory.url ?? advisory.title}`);
    }
  }

  if (keys.size) {
    for (const key of keys) {
      let severity;
      if (key.startsWith("advisory:")) {
        for (const vulnerability of Object.values(report?.vulnerabilities || {})) {
          if ((vulnerability.via || []).some((via) =>
            typeof via === "object" && `advisory:${via.source}` === key)) {
            severity = String(vulnerability.severity || "").toLowerCase();
            break;
          }
        }
        if (!severity) {
          const advisory = Object.values(report?.advisories || {})
            .find((item) => `advisory:${item.id}` === key);
          severity = String(advisory?.severity || "").toLowerCase();
        }
      } else {
        severity = key.split(":").at(-1);
      }
      if (counts[severity] !== undefined) counts[severity] += 1;
    }
  } else {
    const totals = report?.metadata?.vulnerabilities;
    if (totals) {
      counts.critical = Number(totals.critical || 0);
      counts.high = Number(totals.high || 0);
      counts.moderate = Number(totals.moderate || 0);
      counts.low = Number(totals.low || 0);
    }
  }
  counts.total = counts.critical + counts.high + counts.moderate + counts.low;
  return counts;
}

export function collectAdvisoryKeys(report) {
  const keys = new Set();
  if (report?.vulnerabilities && typeof report.vulnerabilities === "object") {
    for (const [name, vulnerability] of Object.entries(report.vulnerabilities)) {
      const severity = String(vulnerability.severity || "").toLowerCase();
      if (!["critical", "high", "moderate", "low"].includes(severity)) continue;
      const vias = Array.isArray(vulnerability.via) ? vulnerability.via : [];
      const advisoryIds = vias
        .filter((via) => typeof via === "object" && via.source != null)
        .map((via) => String(via.source));
      if (advisoryIds.length) {
        for (const id of advisoryIds) keys.add(`${severity}:advisory:${id}`);
      } else {
        keys.add(`${severity}:package:${name}`);
      }
    }
  }
  return [...keys];
}

export async function auditPackage(target) {
  if (target.discoveryError) {
    return {
      ...target,
      success: false,
      reason: target.discoveryError,
      counts: emptyCounts(),
    };
  }

  const result = await new Promise((resolve) => {
    const child = spawn("npm", ["audit", "--omit=dev", "--json"], {
      cwd: target.absolutePath,
      env: { ...process.env, npm_config_audit: "true" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => { stdout += chunk; });
    child.stderr.on("data", (chunk) => { stderr += chunk; });
    child.on("error", (error) => {
      resolve({ success: false, reason: error.code || "npm-not-executable", stderr });
    });
    child.on("close", (exitCode) => resolve({ exitCode: exitCode ?? 2, stdout, stderr }));
  });

  if (result.success === false) {
    return {
      ...target,
      success: false,
      reason: result.reason,
      diagnostic: sanitizeDiagnostic(result.stderr),
      counts: emptyCounts(),
    };
  }
  const parsed = parseAuditOutput(result.stdout, result.exitCode);
  if (!parsed.success) {
    return {
      ...target,
      success: false,
      reason: parsed.reason,
      exitCode: result.exitCode,
      diagnostic: parsed.diagnostic || sanitizeDiagnostic(result.stderr),
      counts: emptyCounts(),
    };
  }
  return {
    ...target,
    success: true,
    reason: null,
    counts: countVulnerabilities(parsed.report),
    advisoryKeys: collectAdvisoryKeys(parsed.report),
  };
}

function sanitizeDiagnostic(value) {
  return String(value || "")
    .replace(/(authorization\s*[:=]\s*(?:bearer|basic)\s+)[^\s,;]+/gi, "$1[REDACTED]")
    .replace(/(_authToken\s*=\s*)[^\s]+/gi, "$1[REDACTED]")
    .replace(/(https?:\/\/)[^/\s@]+@/gi, "$1[REDACTED]@")
    .replace(/[\r\n]+/g, " ")
    .trim()
    .slice(0, 500);
}

function emptyCounts() {
  return { critical: 0, high: 0, moderate: 0, low: 0, total: 0 };
}

async function main() {
  const input = process.argv[2] || ".security/packages.json";
  const output = process.argv[3] || ".security/audit-results.json";
  const packages = JSON.parse(await readFile(input, "utf8"));
  if (!Array.isArray(packages)) {
    throw new Error(`Expected an array of package targets in ${input}`);
  }
  const results = [];
  for (const target of packages) results.push(await auditPackage(target));
  await mkdir(path.dirname(output), { recursive: true });
  await writeFile(output, `${JSON.stringify({ packageResults: results }, null, 2)}\n`);

  const failures = results.filter((result) => !result.success);
  for (const result of failures) {
    const exitCode = result.exitCode === undefined ? "" : ` (exit code ${result.exitCode})`;
    const diagnostic = result.diagnostic ? `: ${result.diagnostic}` : "";
    process.stderr.write(
      `Audit failed for ${JSON.stringify(result.path)}: ${result.reason}${exitCode}${diagnostic}\n`,
    );
  }
  if (results.length === 0) {
    process.stderr.write("No npm package roots were discovered; the report will be marked scan-failed.\n");
  }
  if (failures.length > 0 || results.length === 0) process.exitCode = 1;
}

if (import.meta.url === `file://${process.argv[1]}`) await main();
