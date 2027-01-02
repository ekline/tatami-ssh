# Dependency monitoring

`make audit` runs [the same checker](../scripts/dependency_audit.py) as the
[dependency workflow](../.github/workflows/dependency-audit.yml). It needs Git,
Python 3.11+ and network access to GitHub and `index.crates.io`. On x86-64 Linux
with glibc it verifies the [0.23.0 release](https://github.com/RustSec/rustsec/releases/tag/cargo-audit%2Fv0.23.0)
archive against its pinned SHA-256 before running the binary. Elsewhere, install
that exact tool separately from a trusted empty directory with a current tools
compiler (`cargo install --locked --version 0.23.0 cargo-audit`), then use
`python3 -I scripts/dependency_audit.py --scanner /absolute/path/to/cargo-audit`.
This is independent of the project's Rust 1.88 and stable jobs.

- The checker inventories tracked locks. `Cargo.lock`, `fuzz/protocol/Cargo.lock`
  and `fuzz/wire-core/Cargo.lock` are mandatory. An additional tracked lock is
  scanned but fails inventory review. Missing files and symlinks fail; nothing
  resolves, generates or rewrites locks. The scan includes dev and optional
  packages in the locks, without target or severity filters. It is not a check
  that manifests and locks agree; continue using locked builds for that.
- In an empty temporary directory with private `HOME` and `CARGO_HOME`, invoke
  `cargo-audit audit` directly. Refresh RustSec once via `update-db`, record Git
  HEAD there (the JSON commit field can be null), then `--no-fetch --json
  --no-yanked --file` with each absolute lock path. Recheck the revision and
  validate the scanner status, dependency count, filters and JSON structure.
- **Yanks are checked separately.** With a cold index the scanner can log failed
  lookups even on exit 0. Query the crates.io sparse index once per distinct
  registry crate name, checking every exact locked version. This sends public
  package names, not the lockfiles, to crates.io. Git and path dependencies have
  no registry yank status. Unknown registries or incomplete lookups fail. Yanks
  and advisory notices are warnings, distinct from vulnerability matches.
- The printed directory holds per-lock raw JSON, stderr, yank results and a
  summary with original scanner exits. The checker exits **0** on complete scans
  with no unapproved matches, **1** for unapproved or expired exceptions, **2**
  for incomplete checks. Make itself may return 2 for either failure. CI retains
  reports for five days. A clean result applies only to the scanned locks and
  database snapshot; it does not grant future exceptions.

Run offline tests with
`python3 -I -B -m unittest discover -s scripts -p test_dependency_audit.py`.
These use synthetic scanner responses, not affected dependencies.

## Post-10B audit · 1 January 2027

The [hosted failure at `ecaa46c`](https://github.com/ekline/tatami-ssh/actions/runs/53240996016/job/164875990943)
matched the local pre-edit scan (exits 1/1/0, yanks 4/3/0). After the
[dependency updates](crypto-provider-audit.md#post-10b-remediation), local
`make audit` with cargo-audit 0.23.0 and the same RustSec revision
`4aa6f0f063d6bc82de71ffb96c2e6ac5477029e2` returned:

| Lock | Packages | Exit | Vulnerabilities | Yanks |
|---|---:|---:|---:|---:|
| `Cargo.lock` | 137 | 0 | 0 | 0 |
| `fuzz/protocol/Cargo.lock` | 90 | 0 | 0 | 0 |
| `fuzz/wire-core/Cargo.lock` | 17 | 0 | 0 | 0 |

`crypto-bigint` 0.7.12 and `time` 0.3.55 cleared the advisories. Serde's three
packages at 1.0.230 and `pin-project-lite` 0.2.19 cleared the yank warnings.
No advisory warnings or exceptions. All nine offline tests passed. For hosted
acceptance, check the audit, fuzz run and four CI jobs on the **same SHA**.
Neither a clean scan nor a successful workflow verifies notification delivery.

## Exceptions and review

The [exception list](../scripts/audit-exceptions.json) starts empty. Do not derive
approvals from a scan. Each maintainer-reviewed JSON object needs an exact
`lockfile`, `id`, `crate`, `version`, `source` tuple as reported, plus `owner`,
`rationale` (exposure), `evidence`, `remediation` (tracked task), `expires`
(exclusive UTC `YYYY-MM-DDTHH:MM:SSZ`) and `review_sha256`. No wildcards.

The review digest in the summary covers the advisory, affected package and
versions plus the Git index entries for Rust sources, manifests/TOML, Cargo
locks, Makefile, shell scripts and workflows. This deliberately reopens review
on unrelated changes in that scope too. Unstaged changes in scope prevent relying
on an approval. Review actual dependency paths, features and private-key use even
if the digest matches. New use invalidates the rationale. Remove obsolete entries;
expired ones fail even if the package disappeared. Never pass `--ignore`.

PR runs use the **base SHA's checker, tests and policy** against the candidate
checkout as data. No project builds or candidate Cargo configuration. A proposed
exception cannot clear its own PR. The first PR introducing the checker has no
trusted copy yet and fails closed; review bootstrap separately. Require maintainer
review of the workflow itself as well: base-policy selection alone cannot secure a
workflow someone replaces. Keep PR permissions read-only; no privileged PR events.

## One-time maintainer checklist

These are **pending checks**, not verified settings. The [10B CI](https://github.com/ekline/tatami-ssh/actions/runs/53232646062)
and [fuzz run](https://github.com/ekline/tatami-ssh/actions/runs/53232646037) passed
before monitoring was added; neither verifies the new workflow or notifications.

1. In **Settings → Advanced Security**, confirm dependency graph, all three lock
   locations and Dependabot alerts. [Inspect alerts now](https://github.com/ekline/tatami-ssh/security/dependabot)
   and reconcile each with RustSec; databases and coverage can differ. Enable
   reviewed security-update PRs where supported, not auto-merge. Routine version
   updates are optional. Confirm a working private reporting route before listing
   it in [SECURITY.md](../SECURITY.md).
2. Check [personal notifications](https://github.com/settings/notifications) for
   Dependabot and failed Actions. Verify manual dispatch, then the first daily
   **06:37 UTC** run on the default branch and the actual recipient. For a harmless
   failure drill, use a disposable PR with an unexpected empty `Cargo.lock` in a
   test directory, not a vulnerable package. Close without merging. Confirm the
   failure and recovery notifications; do not publish sensitive details.
3. Protect checker, tests, exceptions and workflow changes with maintainer review.
   Once green, require this job under any merge rules. Check the last successful
   run regularly: [schedules](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)
   can be disabled after 60 days of public-repository inactivity. Keep the daily
   scan independent of PRs and fuzzing.
4. Separately review pinned OpenSSH sources/checksums, GitHub Actions revisions,
   scanner releases, compilers, Python, system libraries and other non-Cargo tools.
   Keep the [historical OpenSSH review](openssh-cve-review.md) open before early
   access or public announcement.
