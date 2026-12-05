import { readFile } from "node:fs/promises";

class GistApiError extends Error {
  constructor(status, message, retryDelayMs = null) {
    super(`GitHub Gist API ${status}: ${message}`);
    this.status = status;
    this.retryDelayMs = retryDelayMs;
  }
}

class GistNetworkError extends Error {}

async function gistRequest(url, token, options = {}) {
  let response;
  try {
    response = await fetch(url, {
      ...options,
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${token}`,
        "X-GitHub-Api-Version": "2026-03-10",
        "Content-Type": "application/json",
        ...(options.headers || {}),
      },
    });
  } catch (error) {
    throw new GistNetworkError("GitHub Gist API network request failed", { cause: error });
  }
  if (!response.ok) {
    const body = await response.text();
    const retryAfter = response.headers.get("retry-after");
    const resetHeader = response.headers.get("x-ratelimit-reset");
    const resetAt = Number(resetHeader);
    let retryDelayMs = null;
    if (retryAfter && /^\d+$/.test(retryAfter)) {
      retryDelayMs = Number(retryAfter) * 1000;
    } else if (retryAfter) {
      const retryAt = Date.parse(retryAfter);
      if (Number.isFinite(retryAt)) retryDelayMs = Math.max(0, retryAt - Date.now());
    }
    if (
      retryDelayMs === null &&
      response.headers.get("x-ratelimit-remaining") === "0" &&
      resetHeader &&
      Number.isFinite(resetAt)
    ) {
      retryDelayMs = Math.max(0, resetAt * 1000 - Date.now());
    }
    throw new GistApiError(
      response.status,
      body.slice(0, 300),
      retryDelayMs,
    );
  }
  return response.status === 204 ? null : response.json();
}

export function mergeGistReport(current, existing) {
  let previous = null;
  if (existing) {
    if (existing.truncated) {
      throw new Error("Existing Gist report is truncated; refusing to overwrite it");
    }
    if (typeof existing.content !== "string") {
      throw new Error("Existing Gist report has no readable content");
    }
    try {
      previous = JSON.parse(existing.content);
    } catch {
      throw new Error("Existing Gist report is not valid JSON");
    }
    if (!previous || typeof previous !== "object" || Array.isArray(previous)) {
      throw new Error("Existing Gist report must contain a JSON object");
    }
  }

  if (["passing", "vulnerabilities-found"].includes(current.status)) {
    current.lastSuccessfulScanTimestamp = current.scanTimestampUtc;
    current.lastSuccessfulScanDate = current.scanTimestampUtc.slice(0, 10);
  } else if (previous?.lastSuccessfulScanTimestamp) {
    current.lastSuccessfulScanTimestamp = previous.lastSuccessfulScanTimestamp;
    current.lastSuccessfulScanDate = previous.lastSuccessfulScanDate ||
      previous.lastSuccessfulScanTimestamp.slice(0, 10);
  }
  current.badge.lastScanDate = current.lastSuccessfulScanDate;
  if (["scan-failed", "partial"].includes(current.status) && previous) {
    current.badge.critical = previous.badge?.critical ?? previous.criticalVulnerabilities ?? 0;
    current.badge.high = previous.badge?.high ?? previous.highVulnerabilities ?? 0;
    current.badge.moderate = previous.badge?.moderate ?? previous.moderateVulnerabilities ?? 0;
    current.badge.low = previous.badge?.low ?? previous.lowVulnerabilities ?? 0;
  }
  return current;
}

function shouldRetry(error) {
  if (error instanceof GistApiError) {
    return [429, 500, 502, 503, 504].includes(error.status) ||
      (error.status === 403 && error.retryDelayMs !== null);
  }
  return error instanceof GistNetworkError;
}

export async function publishGist({ gistId, token, filename, report }) {
  if (!gistId) throw new Error("GIST_ID is required");
  if (!token) throw new Error("GIST_TOKEN is required");
  if (!filename) throw new Error("Gist filename is required");
  if (!report || typeof report !== "object" || Array.isArray(report)) {
    throw new Error("Report must be a JSON object");
  }
  const base = `https://api.github.com/gists/${encodeURIComponent(gistId)}`;
  for (let attempt = 0; attempt < 5; attempt += 1) {
    try {
      const gist = await gistRequest(base, token);
      if (gist.truncated) {
        throw new Error("Gist file list is truncated; refusing an unsafe report update");
      }
      if (gist.public !== false) {
        throw new Error("Configured Gist must be a Secret Gist (public=false)");
      }
      const existing = gist.files?.[filename];
      const merged = mergeGistReport(report, existing);
      const payload = { files: { [filename]: { content: JSON.stringify(merged, null, 2) } } };
      await gistRequest(base, token, { method: "PATCH", body: JSON.stringify(payload) });
      return merged;
    } catch (error) {
      if (!shouldRetry(error) || attempt === 4) throw error;
      const retryDelayMs = error.retryDelayMs ?? 500 * (2 ** attempt);
      if (retryDelayMs > 60_000) {
        throw new Error(`${error.message}; retry delay exceeds 60 seconds`, { cause: error });
      }
      await new Promise((resolve) => setTimeout(resolve, retryDelayMs));
    }
  }
}

async function main() {
  const [reportPath, filename] = process.argv.slice(2);
  if (!reportPath || !filename) throw new Error("Usage: publish-gist.mjs <report.json> <filename>");
  const report = JSON.parse(await readFile(reportPath, "utf8"));
  await publishGist({
    gistId: process.env.GIST_ID,
    token: process.env.GIST_TOKEN,
    filename,
    report,
  });
  process.stdout.write(`Updated Gist file ${filename}\n`);
}

if (import.meta.url === `file://${process.argv[1]}`) await main();
