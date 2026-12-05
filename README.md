# Production dependency security audit

This GitHub Actions workflow checks the **production dependencies** in npm projects and publishes a JSON security report to a GitHub Secret Gist. It can find npm projects in subdirectories and understands npm workspaces.

It reads committed `package.json` and `package-lock.json` files and runs `npm audit --omit=dev`. It does not install dependencies, change project files, or commit or push to your repository.

## Add it to your repository

You need a GitHub repository with Actions enabled, npm `package.json` and `package-lock.json` files, and a GitHub account to create a Secret Gist and token.

### 1. Copy the workflow and scripts

Copy these paths from this project into your repository, keeping the same directory structure:

```text
scripts/security/
.github/workflows/security-audit.yml
```

The workflow uses Node.js 22. No `npm install` step is needed.

### 2. Create a Secret Gist

Create a **Secret Gist** with a placeholder file, such as `README.txt`, then copy its Gist ID from the URL. A Secret Gist is unlisted, **not private**: anyone with its URL can read it. Do not use it for reports that must be confidential.

If you plan to use this workflow in several repositories, they can publish separate report files to the same Gist.

### 3. Create a token and add repository secrets

For safer setup, use a dedicated GitHub bot account to create a fine-grained personal access token with **Gists: read and write** permission. Gist write permission applies to the account's Gists generally, not just the one you created for reports.

In the repository, go to **Settings → Secrets and variables → Actions → New repository secret** and add:

| Secret name | Value |
| --- | --- |
| `GIST_TOKEN` | The fine-grained token |
| `GIST_ID` | The Gist ID, not its full URL |

The workflow only needs the repository's default `GITHUB_TOKEN` permission to read contents. It does not need permission to write to the repository.

### 4. Check the branch setting

The included workflow scans `main`, even if you start a manual run from another branch. If your default branch is not named `main`, update the workflow in these three places:

1. The checkout `ref` under **Check out main**.
2. The branch argument passed to `generate-report.mjs`.
3. The `-main.json` suffix in the filename passed to `publish-gist.mjs`.

Use the same branch name in all three places. The branch is part of the report filename, so reports from different branches do not overwrite each other.

### 5. Run the audit

Open **Actions → Production dependency security audit → Run workflow**. The workflow also runs every Monday at 05:17 UTC. You can change the schedule in the `on.schedule` section of the workflow.

The result is written to a Gist file named:

```text
<repository-owner>-<repository-name>-<branch>.json
```

For example, `octocat-example-main.json`. The workflow updates only that file and leaves other files in the Gist alone. If publishing succeeds but an npm audit fails, the workflow reports the failure and marks the run as failed.

## Add status badges

Add these lines to your repository's README. Replace `GIST_OWNER`, `GIST_ID`, and the example report filename with your own values. For example, use `octocat-example-main.json` for the report file shown above.

```markdown
## Security status

![Security Status](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fgist.githubusercontent.com%2FGIST_OWNER%2FGIST_ID%2Fraw%2FOWNER-REPOSITORY-BRANCH.json&query=%24.badge.status&label=Security&color=lightgrey)
![Critical](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fgist.githubusercontent.com%2FGIST_OWNER%2FGIST_ID%2Fraw%2FOWNER-REPOSITORY-BRANCH.json&query=%24.badge.critical&label=Critical&color=red)
![High](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fgist.githubusercontent.com%2FGIST_OWNER%2FGIST_ID%2Fraw%2FOWNER-REPOSITORY-BRANCH.json&query=%24.badge.high&label=High&color=orange)
![Moderate](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fgist.githubusercontent.com%2FGIST_OWNER%2FGIST_ID%2Fraw%2FOWNER-REPOSITORY-BRANCH.json&query=%24.badge.moderate&label=Moderate&color=yellow)
![Low](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fgist.githubusercontent.com%2FGIST_OWNER%2FGIST_ID%2Fraw%2FOWNER-REPOSITORY-BRANCH.json&query=%24.badge.low&label=Low&color=blue)
![Last Scan](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fgist.githubusercontent.com%2FGIST_OWNER%2FGIST_ID%2Fraw%2FOWNER-REPOSITORY-BRANCH.json&query=%24.badge.lastScanDate&label=Last%20Scan&color=lightgrey)
```

## Understanding the report

The report includes vulnerability counts by severity, the number of audited and failed packages, per-package results, the scan time, and badge values. Its status is one of:

| Status | Meaning |
| --- | --- |
| `passing` | Every discovered package was audited successfully, with no vulnerabilities found. |
| `vulnerabilities-found` | Every discovered package was audited successfully, and at least one vulnerability was found. |
| `scan-failed` | No package audit completed reliably, or no npm package roots were discovered. |
| `partial` | At least one package audit succeeded and at least one failed. |

Failed and partial reports retain the previous successful scan date and badge counts, when available. Check the current status before interpreting those counts: they may be from an earlier scan.

## What gets scanned

- The scanner looks for `package.json` and `package-lock.json` in the repository root and subdirectories.
- npm workspace members covered by a workspace root are not audited twice.
- Common generated or dependency directories, including `node_modules`, `dist`, and `build`, are skipped.
- Repositories without npm lockfiles are not supported by this workflow.
- npm needs registry and network access. Invalid or unavailable package metadata can cause an audit to fail.

## Reports across many repositories

Each repository writes a separate file using its owner, repository, and branch in the filename. The workflow serializes runs within each source repository, but GitHub does not coordinate runs across different repositories. Unique filenames and single-file Gist updates keep those writes separate; do not change the setup to update a shared filename or aggregate file concurrently.

GitHub truncates Gist file listings beyond 300 files. The publisher stops rather than risk overwriting a report when it sees a truncated listing. If you reach that scale, use a private repository or another store designed for centralized records.

## Run the tests locally

With Node.js installed, run:

```sh
node --test scripts/security/security.test.mjs
```
