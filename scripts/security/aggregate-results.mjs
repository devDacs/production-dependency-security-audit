export const EMPTY_COUNTS = {
  critical: 0,
  high: 0,
  moderate: 0,
  low: 0,
  total: 0,
};

export function determineStatus(results) {
  if (!Array.isArray(results) || results.length === 0) return "scan-failed";
  const failed = results.filter((result) => !result.success).length;
  const succeeded = results.length - failed;
  if (failed > 0 && succeeded === 0) return "scan-failed";
  if (failed > 0) return "partial";
  const aggregate = aggregateResults(results);
  return aggregate.total > 0 ? "vulnerabilities-found" : "passing";
}

export function aggregateResults(results) {
  const counts = { ...EMPTY_COUNTS };
  const seen = new Set();
  let usedAdvisoryKeys = false;
  for (const result of results) {
    if (!result.success) continue;
    if (Array.isArray(result.advisoryKeys) && result.advisoryKeys.length) {
      usedAdvisoryKeys = true;
      for (const key of result.advisoryKeys) {
        if (seen.has(key)) continue;
        seen.add(key);
        const severity = key.split(":")[0];
        if (counts[severity] !== undefined) counts[severity] += 1;
      }
    }
  }
  if (usedAdvisoryKeys) {
    counts.total = counts.critical + counts.high + counts.moderate + counts.low;
    return counts;
  }
  for (const result of results) {
    if (!result.success) continue;
    for (const [severity, count] of Object.entries(result.counts || {})) {
      if (severity === "total") continue;
      counts[severity] = (counts[severity] || 0) + Number(count || 0);
    }
  }
  counts.total = counts.critical + counts.high + counts.moderate + counts.low;
  return counts;
}
