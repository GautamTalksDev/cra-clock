<div align="center">

# CRA Clock

### 24 hours starts the moment you know.

**The EU Cyber Resilience Act reporting clock, as a GitHub Action.** CRA Clock reads your lockfiles, writes a CycloneDX
SBOM, checks every component against OSV, CISA's Known Exploited Vulnerabilities catalog and FIRST EPSS, and the moment
something you ship is actively exploited it opens an issue with the Article 14 deadlines and pre-filled ENISA drafts.

[Website](https://craclock.gautamkhosla.com) · [Install](#install) · [What it does](#what-it-does) · [Outputs](#outputs) · [README badge](#readme-badge) · [Security](SECURITY.md) · [CRA primer](docs/CRA.md)

[![ci](https://github.com/GautamTalksDev/cra-clock/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/GautamTalksDev/cra-clock/actions/workflows/ci.yml) [![release](https://img.shields.io/github/v/release/GautamTalksDev/cra-clock)](https://github.com/GautamTalksDev/cra-clock/releases) [![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-CRA%20Clock-blue?logo=github)](https://github.com/marketplace/actions/cra-clock) [![license](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

<img src="docs/assets/scanner-demo.png" alt="The CRA Clock scanner on its built-in demo project: 3 actively exploited, 9 likely soon, 48 other known advisories, with log4j-core 2.14.1 and Log4Shell flagged as exploited." width="830">

<sub>The scanner on <a href="https://craclock.gautamkhosla.com">craclock.gautamkhosla.com</a>, run on its built-in demo project (a Java service still shipping Log4Shell). The Action applies the same tiers to your lockfiles on every push.</sub>

</div>

## Quickstart

Add these steps to a job (the full workflow, with the schedule, permissions and artifact upload, is under [Install](#install)):

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
- uses: GautamTalksDev/cra-clock@v1   # pin a release commit SHA in production, see below
  with: { product-name: Acme Router }
```

No repository to wire up yet? [Scan a lockfile in your browser](https://craclock.gautamkhosla.com): nothing is installed
and the lockfile never leaves your browser (only package names and versions go to OSV.dev, and CVE ids to FIRST).

---

## Why

From **11 September 2026**, Article 14 of the EU Cyber Resilience Act requires manufacturers of products with digital
elements made available in the EU to report **actively exploited vulnerabilities** (and severe incidents) through the
single reporting platform set up under the CRA. For an actively exploited vulnerability:

| When | What |
|---|---|
| **24 hours** after becoming aware | Early warning: exploited, which product, which Member States |
| **72 hours** | Notification: nature of the exploit and the vulnerability, corrective and mitigating measures |
| **14 days** after a corrective or mitigating measure is available | Final report |

This applies to products already on the market; the rest of the CRA (including the SBOM obligation) applies from
11 December 2027. Large vendors have PSIRTs. Smaller teams without anyone watching their dependencies can learn about
an exploited component late, for example from a customer report, while the 24 hours may already be running from the
moment they could have known. CRA Clock covers actively exploited vulnerabilities in your
dependencies; severe incidents are outside its scope.

Primary sources: [Regulation (EU) 2024/2847 on EUR-Lex](https://eur-lex.europa.eu/eli/reg/2024/2847/oj) (Article 14,
reporting; Article 71, dates of application) and the European Commission's
[CRA reporting obligations page](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting).

## Install

CRA Clock is on the [GitHub Marketplace](https://github.com/marketplace/actions/cra-clock). Reference the Action by repository as shown below.

```yaml
# .github/workflows/cra-clock.yml
name: cra-clock
on:
  push: { branches: [main] }
  schedule: [{ cron: '17 */6 * * *' }]     # KEV changes daily; check every 6 hours
permissions: { contents: read, issues: write }
jobs:
  clock:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with: { persist-credentials: false }
      - uses: GautamTalksDev/cra-clock@v1
        with:
          product-name: Acme Router
          open-issues: ${{ github.event_name != 'pull_request' }}
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
        if: ${{ !cancelled() }}                  # keep the SBOM and VEX when the clock fails the job
        with: { name: cra-clock, path: cra-clock/ }
```

**Pin by commit SHA (recommended).** Tags can move; a full commit SHA cannot. Pin a release's SHA and let Dependabot
update it:

```yaml
      - uses: GautamTalksDev/cra-clock@<full-40-character-commit-sha> # v1.0.0
```

**Pull requests from forks.** GitHub gives fork pull requests a read-only token, so issues cannot be opened. If issue
creation returns 403 on a `pull_request` event, CRA Clock falls back to the job summary with a note instead of failing; on any other event a 403 fails the run. Set `open-issues: false`
for `pull_request` events (as above) and let the push and schedule runs open the issues.

## What it does

```mermaid
flowchart LR
    R[Your repo<br/>12 lockfile formats] --> S[CycloneDX 1.6 SBOM]
    S --> O[OSV.dev<br/>affected versions]
    O --> K{CISA KEV?}
    O --> E[FIRST EPSS<br/>exploit probability]
    K -- yes --> X[EXPLOITED<br/>Article 14 clock starts]
    E -- ">= threshold" --> L[LIKELY<br/>warning]
    K -- no --> N[known advisory]
    X --> I[Issue: 24h / 72h deadlines,<br/>fix version, ENISA drafts]
    X --> V[CycloneDX VEX<br/>in_triage + evidence]
```

- **Folders not searched**: `node_modules`, `.git`, `vendor`, `dist`, `build`, `target`, virtualenvs and `.next`/`.terraform`, at any depth. A lockfile in one of those is not read and not listed.
- **Lockfiles**: `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt` (`==` pins; other lines make the check partial),
  `poetry.lock`, `Pipfile.lock`, `go.mod`, `Cargo.lock`, `Gemfile.lock`, `composer.lock`, `gradle.lockfile`. go.mod lists the modules it requires; transitive modules missing from an older go.mod (and go.sum) are not read. Entries from git, path or URL sources, replaced Go modules and unpinned requirements are listed as not checked, and the result is then partial, never clean.
- **Signal, not noise**: only CISA KEV evidence (reliable evidence of exploitation in the wild) starts the clock. High EPSS
  is a warning. Everything else is counted in the report and listed in the VEX.
- **The clock never resets**: the time CRA Clock first detected the KEV listing is stored in the issue, keyed by component
  and CVE (not by the order OSV lists its advisory ids in), so re-runs update the countdown instead of restarting it.
  Close the issue when the final report is filed. That time is when CRA Clock detected the listing: your legal 24 hours run
  from when you became aware, so the early warning draft says "Detected by CRA Clock" and asks you to edit the time if you
  knew earlier. Only issues opened by the workflow token (`github-actions[bot]`) or by a personal access token's own account are believed; a GitHub App token is not supported for issues yet. Closing an issue means the final report is filed: CRA Clock leaves a closed issue alone.
- **De-duplicated**: one finding per component and CVE, however many advisory ids describe it.
- **Shareable inside the team**: each issue contains the clock in five lines (component, CVE, detection time, both
  deadlines and the caveat) in a code block, ready to paste into a chat or an incident channel.
- **Never silently clean**: if OSV advisory details or EPSS scores cannot be fetched, the advisory is marked
  `intel-incomplete`, listed in the job summary for manual review, and the job fails unless `allow-incomplete-intel: true`.
  A malformed EPSS answer counts the same way. A CVE that FIRST has simply not scored yet (new or rejected CVEs), in a complete answer (status OK, total equal to the rows returned), has no EPSS signal and does not fail the job: it is never "likely", and CISA KEV still decides "exploited". An answer without that status and total counts as a failed lookup.
  If the CISA KEV catalog cannot be read, or comes back empty, the report says "Could not confirm exploitation status"
  (never "no actively exploited vulnerabilities") and the job exits 2.
- **Symlinks are never followed**: symlinked files and directories in the repo are skipped. Dependency and build folders
  (`node_modules`, `.git`, `vendor`, `dist`, `build`, `target`, `.venv`, `venv`, `__pycache__`, `.next`, `.terraform`) are
  not walked. Anything else that could not be read (a lockfile that does not parse, a file over 50 MB, more than 400
  lockfiles) is counted and makes the check incomplete, never clean.

## Outputs

| File | What |
|---|---|
| `cra-clock/sbom.cdx.json` | CycloneDX 1.6 SBOM with purls and the files each component came from |
| `cra-clock/vex.cdx.json` | CycloneDX 1.6 VEX: each vulnerability, affected components, KEV and EPSS evidence |
| `cra-clock/report.md` | The job summary (also written to the GitHub step summary) |
| Issues labelled `cra-clock` | One per actively exploited vulnerability, with deadlines and drafts |
| `cra-clock/badge.svg`, `cra-clock/badge.json` | Only with `badge: true` or `badge-branch`: the [README badge](#readme-badge) |

Step outputs: `components`, `exploited`, `likely`, `intel-incomplete`, `kev-status`, `coverage`, `sbom`, `vex`, and with the badge on,
`badge-state`, `badge-message`, `badge-svg`, `badge-json`. When the KEV catalog
cannot be read, `exploited` is the word `unknown` (not `0`) and `kev-status` is `unknown`; when the catalog is more than 14
days old `kev-status` is `stale` (the summary says exploitation status could not be confirmed); otherwise it is `ok`.
`exploited` counts findings, one per component and vulnerability; the badge and the summary headline count distinct
vulnerabilities. `coverage` is `complete`, or `partial` when a lockfile could not be read or a limit was reached.

## Inputs

| Input | Default | |
|---|---|---|
| `product-name` | repo name | Used in reports and drafts |
| `product-version` | ref name | Recorded in the SBOM |
| `open-issues` | `true` | `true` or `false`. Open and update Article 14 issues. Use `false` on `pull_request` |
| `fail-on` | `exploited` | `exploited`, `likely`, or `never`. Anything else is an error |
| `epss-threshold` | `0.1` | A number from 0 to 1; EPSS at or above this is "likely". `0` is allowed. Anything else is an error |
| `allow-incomplete-intel` | `false` | `true` lets the job pass when some advisories could not be fully checked, or some lockfiles could not be read (they are still listed, and the badge still says so) |
| `github-token` | `${{ github.token }}` | The token for issues and the badge branch, usually `${{ github.token }}` |
| `output-dir` | `cra-clock` | Where files are written, relative to the workspace (not confined to it; set by the workflow author) |
| `badge` | `false` | `true` or `false`. Write `badge.svg` and `badge.json` to `output-dir` and set the `badge-*` outputs. No extra permission |
| `badge-branch` | empty | Opt-in. Commit the badge to this branch so a README can show it. Must start with `cra-clock`. Needs `contents: write`. See [README badge](#readme-badge) |

Exit codes: `0` no fail condition (not the same as clean: no lockfiles or no components also exit 0; read the `kev-status`, `coverage` and `components` outputs or the badge), `1` a `fail-on` condition, incomplete intelligence, a KEV catalog more than 14 days old, or partial coverage (an unreadable lockfile or entry, a limit reached), `2` invalid input or an outage
(for example, the CISA KEV catalog could not be downloaded, or came back empty; the SBOM, VEX and a report that says
"Could not confirm exploitation status" are still written).

## README badge

Opt-in. The badge says what the last check found, with its date, and nothing else:

| The check | The badge |
|---|---|
| Complete, nothing in CISA KEV | `CRA Clock: no actively exploited components, checked 12 Oct 2026` |
| A shipped component is in CISA KEV | `CRA Clock: 1 actively exploited vulnerability, checked 12 Oct 2026` |
| Some advisories could not be fully checked | `CRA Clock: 3 advisories need manual review, checked 12 Oct 2026` |
| The KEV catalog could not be read | `CRA Clock: exploitation status unknown, 12 Oct 2026` |
| The KEV catalog is more than 14 days old (the date in its version, so a quiet fortnight at CISA reads stale too) | `CRA Clock: check stale, 12 Oct 2026` |
| Lockfiles that could not be read or parsed, or more than one run looks at | `CRA Clock: check incomplete, 12 Oct 2026` |
| No lockfiles, or no components in them | `CRA Clock: no lockfiles found, 12 Oct 2026` |
| The run failed (for example, OSV was down) | `CRA Clock: check failed, 12 Oct 2026` |

Only the first is green. A failed or incomplete check never reads as clean, and a run that fails outright (an error in
the Action itself) replaces the badge with "check failed", so an old clean result is not left standing. A run that is
cancelled, times out or is killed cannot do that: the badge then keeps its last result and its date. It never says
"safe". A check that could not read every lockfile (one that cannot be parsed, more than 400 lockfiles, a file over 50 MB)
reads `check incomplete`, and a found exploited vulnerability is red even when the catalog is stale.

**Files only, no extra permission.** `badge: true` writes `badge.svg` and `badge.json` (the shields.io endpoint
format) to `output-dir` and sets the `badge-*` outputs, for your own steps to use.

**On your README.** A README can only show an image it can fetch, so this part writes to the repository, and only if
you ask for it:

```yaml
name: cra-clock
on:
  push: { branches: [main] }
  schedule: [{ cron: '17 */6 * * *' }]
permissions: { contents: write, issues: write }   # contents: write only for badge-branch
concurrency: { group: cra-clock-badge }             # two runs must not overlap
jobs:
  cra-clock:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<full-40-character-commit-sha> # vX.Y.Z
      # Pin the release by its full commit SHA (a tag can move), with the version in a comment. badge-branch needs
      # v1.1.0 or later: use that release's 40-character SHA from its release page.
      - uses: GautamTalksDev/cra-clock@<full-40-character-commit-sha> # v1.1.0
        with:
          github-token: ${{ github.token }}
          product-name: Acme Router
          badge-branch: cra-clock-badge
```

- The Action commits `badge.svg` and `badge.json` to that branch (it creates it if needed) through the GitHub API, and
  nothing else: no other file and no other branch. The name must start with `cra-clock` and be a valid branch name, and
  the Action refuses to write to a branch that holds any other file, so it can never be `main` or a branch with your
  code. Pick a name nothing else uses. Nothing is committed when the badge has not changed,
  so the branch moves about once a day, when the date on the badge does.
- It is updated only by a push, a schedule or a manual run on your default branch, and only while the commit that run
  checked is still the head of that branch and no newer result is already there: never by a pull request or another
  event, and a re-run of an old run cannot put an old result on your README. Add `concurrency: { group: cra-clock-badge }`
  to the job so two runs do not overlap.
- **The red badge is public.** It tells anyone who sees your README that a shipped component is actively exploited,
  before you have a fix or have notified ENISA. If you would rather not publish that, use `badge: true` without
  `badge-branch` and show the badge yourself.
- `contents: write` lets the workflow token push to any branch of the repository for the length of the job. If you
  would rather not grant that, use `badge: true` without `badge-branch`.
- If publishing is refused (403), the job summary says so and the run does not fail.

The job summary prints the Markdown for your README:

```markdown
[![CRA Clock](https://raw.githubusercontent.com/OWNER/REPO/cra-clock-badge/badge.svg)](https://github.com/OWNER/REPO/commits/cra-clock-badge)
```

What it reveals: the image is a file in your own public repository, served by GitHub; nothing goes to CRA Clock or
anyone else. It links to the branch's commits: each one is made by a run, with the run's link and the commit it checked
in its message, so anyone can check a badge against the run that made it (`badge.svg` names the KEV catalog version in
its description). A private repository's files are not public, so this works for public repositories only. To use shields.io
styling instead, point its endpoint badge at `https://raw.githubusercontent.com/OWNER/REPO/cra-clock-badge/badge.json`;
shields.io then fetches that file, so it learns your repository name and the badge text, both already public.

The date only moves while the workflow runs. GitHub stops scheduled workflows in a repository with no activity for 60
days; the badge then keeps its last date, which is why the date is on it.

## Try it without installing

The [website](https://craclock.gautamkhosla.com) scans a lockfile in your browser with the same parsers and tiers. The
lockfile never leaves your browser: only package names and versions are sent to OSV.dev, and only CVE ids to FIRST.
Click "Try a vulnerable demo project" to see a Java service still shipping Log4Shell (disclosed December 2021) light up.

After a complete check the page offers a share card: "0 actively exploited components in my lockfile, checked
12 Oct 2026 against the CISA KEV catalog ..." (or how many are), drawn in your browser and saved straight from it,
nothing uploaded. It shows counts, the date and the KEV catalog version; package names only if you tick the box. There
is no card when the check was incomplete (the KEV catalog could not be read or is more than 14 days old, not every
component was checked, or an advisory needs manual review), because it could read as a clean result.

## Develop

```bash
node --test test/*.test.mjs     # parsers for every format, the clock, untrusted-text handling, KEV outages, end to end
node site/dev.mjs 8792          # the website, with a live KEV mirror
```

## Not legal advice

CRA Clock prepares drafts and evidence; it does not submit anything for you. Check whether your product is in scope.
CISA KEV is one reliable source of exploitation evidence; if you learn of exploitation another way, the clock started then.

## License

Apache-2.0.
