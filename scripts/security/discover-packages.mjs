import { readdir, readFile, stat } from "node:fs/promises";
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";

const IGNORED = new Set([
  ".git",
  "node_modules",
  ".next",
  "dist",
  "coverage",
  "build",
  "vendor",
]);

async function walk(directory, root, found) {
  const entries = await readdir(directory, { withFileTypes: true });

  for (const entry of entries) {
    if (!entry.isDirectory() || IGNORED.has(entry.name)) continue;
    const absolute = path.join(directory, entry.name);
    const packageJson = path.join(absolute, "package.json");
    const lockFile = path.join(absolute, "package-lock.json");
    const hasPackage = await fileExists(packageJson);
    const hasLock = await fileExists(lockFile);

    if (hasPackage || hasLock) {
      found.push({
        absolute,
        relative: path.relative(root, absolute) || ".",
        packageJson: hasPackage ? packageJson : null,
        lockFile: hasLock ? lockFile : null,
        discoveryError: null,
      });
    }
    await walk(absolute, root, found);
  }
}

function matchesWorkspacePattern(relative, patterns) {
  return patterns.some((pattern) => {
    const normalized = pattern.replaceAll("\\", "/").replace(/\/+$/, "");
    if (normalized.endsWith("/*")) {
      const base = normalized.slice(0, -2);
      return relative.startsWith(`${base}/`) &&
        !relative.slice(base.length + 1).includes("/");
    }
    if (normalized.endsWith("/**")) {
      return relative.startsWith(normalized.slice(0, -3) + "/");
    }
    return relative === normalized;
  });
}

export async function discoverPackages(root) {
  const resolvedRoot = path.resolve(root);
  const found = [];
  const rootPackageJson = path.join(resolvedRoot, "package.json");
  const hasRootPackage = await fileExists(rootPackageJson);
  const rootLockFile = path.join(resolvedRoot, "package-lock.json");
  const hasRootLock = await fileExists(rootLockFile);
  if (hasRootPackage || hasRootLock) {
    found.push({
      absolute: resolvedRoot,
      relative: ".",
      packageJson: hasRootPackage ? rootPackageJson : null,
      lockFile: hasRootLock ? rootLockFile : null,
      discoveryError: null,
    });
  }
  await walk(resolvedRoot, resolvedRoot, found);

  const unique = new Map();
  for (const item of found) unique.set(item.absolute, item);

  for (const item of unique.values()) {
    if (!item.packageJson || !item.lockFile) continue;
    let manifest;
    try {
      manifest = JSON.parse(await readFile(item.packageJson, "utf8"));
    } catch {
      item.discoveryError = "invalid-package-json";
      continue;
    }
    if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
      item.discoveryError = "invalid-package-json";
      continue;
    }
    const workspaces = Array.isArray(manifest.workspaces)
      ? manifest.workspaces
      : manifest.workspaces?.packages;
    if (
      manifest.workspaces !== undefined &&
      (!Array.isArray(workspaces) || workspaces.some((pattern) => typeof pattern !== "string"))
    ) {
      item.discoveryError = "invalid-package-json";
      continue;
    }
    if (!Array.isArray(workspaces)) continue;

    for (const member of unique.values()) {
      if (member.absolute === item.absolute) continue;
      const relative = path.relative(item.absolute, member.absolute).replaceAll("\\", "/");
      if (relative.startsWith("../") || matchesWorkspacePattern(relative, workspaces)) {
        member.workspaceCovered = true;
      }
    }
  }

  const targets = [];
  for (const item of unique.values()) {
    if (item.workspaceCovered) continue;
    if (item.packageJson && !item.discoveryError) {
      try {
        const manifest = JSON.parse(await readFile(item.packageJson, "utf8"));
        if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
          item.discoveryError = "invalid-package-json";
        }
      } catch {
        item.discoveryError = "invalid-package-json";
      }
    } else if (!item.packageJson) {
      item.discoveryError = "missing-package-json";
    }
    if (!item.lockFile && !item.discoveryError) {
      item.discoveryError = "missing-package-lock";
    }
    targets.push(item);
  }

  return targets
    .map((item) => ({
      name: path.basename(item.absolute),
      path: item.relative,
      absolutePath: item.absolute,
      packageJson: item.packageJson,
      lockFile: item.lockFile,
      discoveryError: item.discoveryError,
    }))
    .sort((a, b) => a.path.localeCompare(b.path));
}

async function fileExists(file) {
  try {
    await stat(file);
    return true;
  } catch (error) {
    if (error.code === "ENOENT" || error.code === "ENOTDIR") return false;
    throw error;
  }
}

async function main() {
  const root = process.argv[2] ? path.resolve(process.argv[2]) : process.cwd();
  const output = process.argv[3];
  const packages = await discoverPackages(root);
  const json = `${JSON.stringify(packages, null, 2)}\n`;
  if (output) {
    await mkdir(path.dirname(path.resolve(output)), { recursive: true });
    await writeFile(output, json);
  } else {
    process.stdout.write(json);
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  await main();
}
