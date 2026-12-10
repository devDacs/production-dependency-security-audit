# Production dependency security audit

This reusable GitHub Actions workflow audits **production dependencies** in npm projects and publishes a JSON report to a GitHub Secret Gist. It discovers npm projects in subdirectories and understands npm workspaces.

The workflow reads committed `package.json` and `package-lock.json` files and runs `npm audit --omit=dev`. It does not install dependencies, change consumer files, or commit or push to a consumer repository. Generated reports remain on the Actions runner and are not committed.

## How it works

The reusable workflow is maintained in this repository. A consumer adds only a caller workflow that defines its triggers, target branch, Gist ID, and Gist token. Consumers do not copy this project's workflow implementation or audit scripts.

When called, the workflow:

1. Checks out the consumer repository at the requested branch into `source/`.
2. Checks out the central implementation repository at the exact repository and commit that define the reusable workflow, into `implementation/`.
3. Uses Node.js 22 to discover npm package roots and sequentially run `npm audit --omit=dev --json`.
4. Generates the existing JSON report and publishes the consumer's branch-specific file to the configured Secret Gist.
5. Fails the overall workflow if an audit or required workflow operation fails. Audit failures are reported before the final failure decision.

The workflow requests only `contents: read`; it does not write to the consumer repository. The Gist token is passed as a reusable-workflow secret and is exposed only to the publishing step. The two checkouts do not persist credentials.

## Consumer prerequisites

- GitHub Actions enabled.
- An npm project with committed `package.json` and `package-lock.json` files.
- A Secret Gist for reports and a fine-grained personal access token with Gists read/write permission.
- A repository Actions secret named `GIST_TOKEN`.
- A repository or organization Actions variable named `SECURITY_GIST_ID`, containing the Gist ID (not the full URL).
- The caller workflow grants `contents: read`.

Use a dedicated bot account for the Gist token where practical. Gist write permission applies to the token owner's Gists generally, not only the configured report Gist.

A Secret Gist is **unlisted, not private**: anyone with its URL can read it. Do not publish reports containing information that must remain confidential.

This is a public proof of concept intended for GitHub.com and public consumer repositories. Private-repository testing may be used internally, but private repositories are not an external support commitment. GitHub documents that the `job.workflow_repository` and `job.workflow_sha` properties used to locate the central implementation are not available on GitHub Enterprise Server; GHES is not supported by this workflow.

## Add a caller workflow

Create a small workflow in the consumer repository, for example `.github/workflows/security-audit.yml`:

```yaml
name: Production Dependency Security Audit

on:
  schedule:
    - cron: "17 5 * * 1"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  audit:
    uses: devDacs/production-dependency-security-audit/.github/workflows/security-audit.yml@v1
    with:
      branch: main
      gist_id: ${{ vars.SECURITY_GIST_ID }}
    secrets:
      GIST_TOKEN: ${{ secrets.GIST_TOKEN }}
```

The example uses the existing Monday 05:17 UTC schedule. The consumer controls the schedule and can change it or add other supported triggers. `workflow_dispatch` starts the caller workflow; `branch` selects the source branch scanned, regardless of which caller-workflow ref was selected for the manual run.

Change `branch: main` to the branch to audit. The same value is used for checkout, report metadata, and the report filename. To let a person choose the audit branch at dispatch time, add a `workflow_dispatch` input in the caller and pass it as `branch`.

The central workflow defaults `branch` to `main` if the caller omits it. `gist_id` is required. The Gist ID is configuration, not an authentication credential, so it is supplied as a variable; the token remains a secret.

## Version references

The example uses `@v1`, a moving major-version tag when maintainers update it. It is convenient and can receive compatible updates without editing every caller, but the code behind it can change.

Consumers that want a fixed release can use a version-specific tag such as `@v1.0.0`; maintainers should treat released version tags as immutable, although Git tags can technically be moved unless repository rules prevent it. A full commit SHA is the strongest pin because it identifies an exact commit and cannot move. Pinned consumers must update their caller reference deliberately to receive fixes and features.

The central checkout uses `job.workflow_repository` and `job.workflow_sha`, so its scripts are checked out at the exact commit defining the reusable workflow, even when a caller uses a tag. No separate implementation SHA input is required.

No release tag is created by this project change. Use `@v1` only after maintainers publish that reference.

## Centralized reports and badges

Each consumer publishes one report file named:

```text
<repository-owner>-<repository-name>-<branch>.json
```

For example, the file for the `main` branch of a repository is `<owner>-<repository>-main.json`. The publisher updates only that file and preserves other files in the Gist. Failed and partial reports retain the previous successful scan date and badge counts when available; check `status` before interpreting those retained values.

Add Shields.io dynamic JSON badges to the consumer README. Replace `GIST_OWNER`, `GIST_ID`, and `GIST_FILENAME.json` with the Gist owner, configured Gist ID, and actual report filename (for example, `octocat-example-main.json`):

```markdown
## Security status

![Security Status](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fgist.githubusercontent.com%2FGIST_OWNER%2FGIST_ID%2Fraw%2FGIST_FILENAME.json&query=%24.badge.status&label=Security&color=lightgrey)
![Critical](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fgist.githubusercontent.com%2FGIST_OWNER%2FGIST_ID%2Fraw%2FGIST_FILENAME.json&query=%24.badge.critical&label=Critical&color=red)
![High](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fgist.githubusercontent.com%2FGIST_OWNER%2FGIST_ID%2Fraw%2FGIST_FILENAME.json&query=%24.badge.high&label=High&color=orange)
![Moderate](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fgist.githubusercontent.com%2FGIST_OWNER%2FGIST_ID%2Fraw%2FGIST_FILENAME.json&query=%24.badge.moderate&label=Moderate&color=yellow)
![Low](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fgist.githubusercontent.com%2FGIST_OWNER%2FGIST_ID%2Fraw%2FGIST_FILENAME.json&query=%24.badge.low&label=Low&color=blue)
![Last Scan](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fgist.githubusercontent.com%2FGIST_OWNER%2FGIST_ID%2Fraw%2FGIST_FILENAME.json&query=%24.badge.lastScanDate&label=Last%20Scan&color=lightgrey)
```

## Report statuses

| Status | Meaning |
| --- | --- |
| `passing` | Every discovered package was audited successfully, with no vulnerabilities found. |
| `vulnerabilities-found` | Every discovered package was audited successfully, and at least one vulnerability was found. |
| `scan-failed` | No package audit completed reliably, or no npm package roots were discovered. |
| `partial` | At least one package audit succeeded and at least one failed. |

The report includes severity counts, audited and failed package counts, per-package results, scan time, and badge values. The existing report schema and status behavior are retained.

## What gets scanned and limitations

- The scanner looks for `package.json` and `package-lock.json` in the repository root and subdirectories.
- npm workspace members covered by a workspace root are not audited twice. Workspace matching supports exact paths (for example, `packages/client`), a terminal `/*` for one directory level (for example, `packages/*`), and a terminal `/**` for descendants (for example, `packages/**`). This is a limited subset, not a complete npm glob implementation. Patterns such as `packages/**/test/*`, brace expansion, and negation are not supported; packages not matched by a supported pattern remain independently discoverable and may be audited separately.
- Common generated or dependency directories, including `node_modules`, `dist`, and `build`, are skipped.
- Repositories without npm lockfiles are not supported. Yarn, pnpm, and other package managers are not supported.
- npm registry and network access are required. Invalid or unavailable package metadata can cause an audit to fail.
- Runs for the same consumer repository and branch are serialized by the workflow concurrency group. Separate consumer repositories sharing a Gist are not globally serialized; each run updates only its report filename, so updates to different report files are isolated. Cross-repository concurrent updates remain an operational limitation.
- GitHub truncates Gist file listings beyond 300 files. The publisher stops rather than risk overwriting a report when it sees a truncated listing.

## Run the tests locally

With Node.js installed, run:

```sh
node --test scripts/security/security.test.mjs
```
