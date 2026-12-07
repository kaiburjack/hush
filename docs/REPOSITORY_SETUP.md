# Repository setup (maintainers)

One-time settings for `github.com/HBTGmbH/hush` that cannot live in the
repository itself. Paths refer to the repository's **Settings** unless noted.

## 1. General (before the first push)

Create the repository empty (no README, license or .gitignore) and make these
settings **before pushing anything**: the first push to `main` already runs
the Release workflow, which needs the `release` environment and the
permission to open the release PR. Do section 4 now as well, and section 6
if you use the GitHub App. The ruleset (section 3) comes after the first
push, once the workflows have run and their check names are selectable.

- *General → Pull Requests*: allow **squash merging** only, with *Default
  commit message* = **Pull request title** (the title is the Conventional
  Commit release-please reads). Disable merge commits and rebase merging.
  Enable *Allow auto-merge* (section 3a) and *Automatically delete head
  branches*. *Always suggest updating pull request branches* is optional: the
  merge queue (section 3) tests every PR on top of the current `main` anyway.
- *Actions → General*: *Workflow permissions* = **Read repository contents and
  packages permissions** (every workflow declares what it needs), and **allow
  GitHub Actions to create and approve pull requests** (release-please opens the
  release PR with `GITHUB_TOKEN` unless the App from section 6 is configured).
  Optionally *Require actions to be pinned to a full-length commit SHA*.
- *Environments*: create **`release`** with *Deployment branches and tags* =
  **Selected branches and tags**, with one rule for the branch `main`; no
  required reviewers (it runs on every push to main). It holds the optional release-please App secret (section 6).

## 2. First push and first release

1. With the settings of section 1 in place, push `main`. **The first commit
   must have a released type**, e.g. `feat: initial release` (`fix:` works
   as well): release-please opens a
   release PR only for commits whose type it releases (`feat`, `fix`, `perf`,
   `revert`, `deps`), ignores non-conventional commits, and with nothing but
   hidden types such as `chore:` or `docs:` opens none. With `feat:` or
   `fix:` alike, the **first release is 0.1.0** (`"initial-version"` in
   `release-please-config.json`). The manifest's
   `0.0.0` and the `0.0.0` in `charts/hush/Chart.yaml` only mark
   "unreleased". To start at another version, add a footer line
   `Release-As: X.Y.Z` to the commit body.
2. The Release workflow then opens the release PR `chore(main): release 0.1.0`
   (with the CHANGELOG and the version bump in `web/package.json`,
   `web/package-lock.json` and `charts/hush/Chart.yaml`). Merge it (squash) to
   release; see section 7.

## 3. Ruleset for `main`

*Rules → Rulesets → New branch ruleset*, enforcement **Active**, target the
default branch:

- **Restrict deletions** and **Block force pushes**.
- **Require linear history**.
- **Require a pull request before merging**: 1 approval (or 0 for a solo
  maintainer), dismiss stale approvals, require conversation resolution,
  *Allowed merge methods* = **Squash**.
- **Require status checks to pass**, with these checks (source: GitHub
  Actions). Leave *Require branches to be up to date before merging* **off**:
  the merge queue below does that job. With it on, every merge to `main`
  makes the other PRs out of date, and auto-merge (Dependabot, section 3a)
  stalls until someone updates each branch by hand.

  | Check | Workflow | Notes |
  |---|---|---|
  | `ci-ok` | CI | aggregates all CI jobs; skipped jobs (docs-only PRs) count as passed |
  | `lint-ok` | Lint | zizmor, actionlint, shellcheck, hadolint, yamllint, version sync, gitleaks (full history) |
  | `pr-title` | PR title | Conventional Commit title |
  | `dependency-review` | Dependency review | vulnerable or new risky dependencies |
  | `analyze (go)`, `analyze (javascript-typescript)`, `analyze (actions)` | CodeQL | optional but recommended |

  Run each workflow once (open a test PR) before adding its checks, so the
  names are selectable.
- **Require code scanning results** (CodeQL, *High or higher*) if desired.
- **Require merge queue**: *Merge method* **Squash** (the queue's squash
  commit takes the PR title, like a manual squash merge), *Build concurrency*
  e.g. 5, *Only merge non-failing pull requests*, *Status check timeout* e.g.
  60 minutes (above CI's longest job). The queue builds each PR on top of
  `main` plus the PRs ahead of it and runs the required checks on that
  `merge_group` commit: every required workflow also runs on `merge_group`
  (`ci-ok` and `lint-ok` with all jobs, the CI path filter treating it like a
  push; `pr-title` passes there because the title was checked on the PR;
  `dependency-review` compares the queue's base and head; CodeQL analyses
  the merge commit).
- Bypass list: empty. (Release-please never pushes to `main` directly; it
  merges through the release PR like everyone else.)

A tag ruleset for `v*` (restrict updates and deletions) protects published
tags. If you also restrict *creation*, add the release-please App (or
*GitHub Actions*) to its bypass list, because the Release workflow creates the
tag.

## 3a. Dependabot auto-merge

`.github/workflows/dependabot-auto-merge.yml` approves Dependabot's patch and
minor updates and, **with the GitHub App from section 6**, enables
auto-merge (`gh pr merge --auto`) with the App's token: once the PR's checks
pass, GitHub adds it to the merge queue, which merges it after the checks
pass again on top of `main`. It also approves **digest-only updates**: a
container image whose tag stays and whose digest changes (e.g. Chainguard's
Valkey, which only publishes `latest`). Dependabot reports no update type
for those; the workflow accepts them only when every changed line of the
diff differs in nothing but `sha256:` digests. Majors (which the Dependabot
groups leave to PRs of their own), version changes Dependabot could not
classify, and anything that fails a check wait for a human.

**Without the App** the workflow only approves, and comments on the PR (once)
that a maintainer must add it to the merge queue. It does not enable
auto-merge with `GITHUB_TOKEN`: a merge-queue entry made with that token
would most likely trigger no `merge_group` workflows (events caused by
`GITHUB_TOKEN` start no workflows), so the required checks would never
report and the PR would sit in the queue until it times out.

Every new commit on the PR is judged again. When it is not eligible
(Dependabot updated a grouped PR in place with a major, say, or someone else
pushed to the branch), the run turns auto-merge off (`gh pr merge
--disable-auto`), takes the PR out of the merge queue, and dismisses its own
earlier approvals (best effort; *dismiss stale approvals* in the ruleset
does it too). An approval or auto-merge for an earlier commit never merges a
later one.

It needs:

- *General → Pull Requests → Allow auto-merge*: on.
- *Actions → General → Allow GitHub Actions to create and approve pull
  requests*: on (section 1). The approval comes from `github-actions[bot]`
  and counts for the ruleset's required approval. If it is off, the
  workflow warns, and the PR needs a human approval.
- Required status checks in the ruleset (section 3): without them
  auto-merge would merge immediately.
- The App from section 6, for auto-merge (see above), with its key as a
  Dependabot secret.
- The workflow runs on `pull_request` for PRs opened by `dependabot[bot]`,
  whose runs GitHub grants the `contents: write` and `pull-requests: write`
  the job asks for. It approves and enables auto-merge only in runs
  triggered by Dependabot itself; a run triggered by someone else (a
  maintainer pushing to the Dependabot branch) only revokes, as above. The
  approval and auto-merge are tied to the commit the run checked
  (`commit_id`, `--match-head-commit`): with *dismiss stale approvals*, a
  later push needs a human review.
- Check on the first Dependabot PR: that the `github-actions[bot]` approval
  counts towards the ruleset's required approval, and that the run sees the
  repository variable `CI_APP_CLIENT_ID`. If `vars` are not available to
  Dependabot-triggered runs, the token step is skipped and the run falls
  back to approving only (the comment asks for a manual enqueue).

With the App's token, the merge queue's `merge_group` runs and the push
to `main` after the merge trigger workflows like a person's would (CI, Lint
and Release run on `main`). To turn auto-merge off, disable the workflow
(*Actions → Dependabot auto-merge → Disable workflow*).

## 4. Security features

*Security* (or *Advanced Security*):

- **Private vulnerability reporting**: enable (SECURITY.md points to it).
- **Dependency graph**, **Dependabot alerts** and **Dependabot security
  updates**: enable. Version updates come from `.github/dependabot.yml`.
- **Secret scanning** and **Push protection**: enable.
- **Code scanning**: CodeQL runs from `.github/workflows/codeql.yml`
  (do *not* enable "default setup", it conflicts with the workflow). zizmor and
  OpenSSF Scorecard upload SARIF into code scanning as well.
- Optional: **Immutable releases**. They are compatible with the release flow:
  release-please creates a *draft*, the workflow uploads every asset and
  publishes the release last.

## 5. GHCR package

The first push to `main` publishes `ghcr.io/hbtgmbh/hush:edge`. Then, in the
organisation's *Packages* → `hush` → *Package settings*:

- **Change visibility → Public** (so `docker pull` and `cosign verify` work
  anonymously; the nightly Trivy scan uses a token until then).
- **Connect repository** → `HBTGmbH/hush` (shows the README, links the
  package) and under *Manage Actions access* give the repository **Write**
  access (the workflow pushes with `GITHUB_TOKEN`).
- Optionally add a cleanup policy for untagged and `sha-*` versions older than
  a few months (keep release tags).

The first release also publishes the Helm chart as a second package,
`charts/hush` (`oci://ghcr.io/hbtgmbh/charts/hush`). It starts private as
well: give it the same settings (**Public**, connected to `HBTGmbH/hush`,
**Write** Actions access for the repository), otherwise `helm install` and
`cosign verify` need a login. Don't add a cleanup policy to it: every version
is a release.

## 6. Optional: a GitHub App token (release PRs and Dependabot merges)

Pull requests opened with the default `GITHUB_TOKEN` **do not trigger
workflows**, so the release PR gets no CI checks and, with required checks,
cannot be merged without an admin bypass (you can also close and reopen it,
or push an empty commit to it, to trigger CI). Tags and releases created with
`GITHUB_TOKEN` don't trigger workflows either, which is why the release build
runs inside the same workflow run (gated on `release_created`).

The same goes for auto-merge requested with `GITHUB_TOKEN` (section 3a):
the merge queue's `merge_group` checks most likely never start, and the
push to `main` runs no workflows. That is why the Dependabot workflow only
enables auto-merge with the App's token. One App covers both: with its token
the release PR runs CI like any other PR, and a Dependabot PR goes through
the merge queue on its own and runs CI, Lint and Release on `main`.

1. Create a GitHub App owned by the organisation (*Developer settings → GitHub
   Apps*): no webhook; repository permissions **Contents: Read and write**,
   **Pull requests: Read and write**, **Issues: Read and write** (labels),
   **Workflows: Read and write** (GitHub refuses an App's merge of a PR that
   changes `.github/workflows/` without it, e.g. a Dependabot actions
   update), **Metadata: Read**. Install it on `HBTGmbH/hush` only.
2. Add the repository **variable** `CI_APP_CLIENT_ID` (the App's client ID;
   *Secrets and variables → Actions → Variables*, at repository level so
   both workflows see it).
3. Add a generated private key (PEM) as the **secret** `CI_APP_PRIVATE_KEY`
   twice: as an environment secret of `release` (for release-please), and as
   a **Dependabot secret** (*Secrets and variables → Dependabot*). Runs
   triggered by Dependabot see only Dependabot secrets, never Actions or
   environment secrets, so the auto-merge workflow needs that copy. Rotate
   both together.

Both workflows use the App token when the variable is set. Release-please
uses it for the whole job, else `GITHUB_TOKEN`. The auto-merge workflow uses
it only for `gh pr merge --auto` (the approval stays with `GITHUB_TOKEN`, a
different identity from the one that merges); without it, that workflow
approves only and asks for a manual enqueue. With the variable set but the
Dependabot secret missing, the auto-merge job fails instead of falling back.

Trade-off: the App can write to the repository's contents, so its key is a
credential worth protecting (environment secret restricted to `main`, a
Dependabot secret that only workflows referencing it receive, rotate it, no
other installations). A fine-grained PAT would work too, but is tied to
a person and expires; the App is preferred. Without either, releases still
work, with two manual steps: the release PR's CI needs the nudge above, and
a maintainer adds each approved Dependabot PR to the merge queue (section
3a).

## 7. What a release does and how to recover

Merging the release PR triggers the Release workflow on `main`:

1. `release-please` creates the `vX.Y.Z` tag and a **draft** release with the
   changelog.
2. `web` (read-only token) builds the web app.
3. `binaries` runs GoReleaser (`.goreleaser.yaml`): the static
   `hush`/`hush-cli` archives for linux, darwin and windows on amd64 and
   arm64 (reproducible: no cgo, `-trimpath`, commit timestamps), their SPDX
   SBOMs (syft), the Helm chart package `hush-X.Y.Z.tgz` and
   `checksums.txt`, signed keylessly (`checksums.txt.sigstore.json`), all
   uploaded into the draft (GoReleaser finds it by its name, `vX.Y.Z`, and
   keeps its notes). Then a build provenance attestation covers every file
   in `checksums.txt`.
4. `image` builds `linux/amd64` + `linux/arm64`, pushes `X.Y.Z`, `X.Y`, `X`
   (from 1.0), `latest`, `edge` and `sha-<short>`, signs the digest with
   cosign and attaches BuildKit SBOM/provenance plus a GitHub attestation.
   `sha-<short>` and the `org.opencontainers.image.revision` label name the
   commit built (release-please's `sha`, passed on as `revision`); `edge` only moves when that commit
   is the head of `main`.
5. `chart` checks the chart package against `checksums.txt`, pushes it with
   the helm pinned in `tools/go.mod` to `oci://ghcr.io/hbtgmbh/charts`, signs
   its digest with cosign and attaches a GitHub attestation.
6. `publish-release` un-drafts the release (the notes list the image and
   chart digests).

Every job builds the commit the release is tagged at (release-please's
`sha` output, which the `release-please` job passes on as `revision`), not the
head of `main`.

If a job fails, fix the cause and use **Re-run failed jobs** on that run (the
outputs of `release-please` are kept; GoReleaser replaces assets it already
uploaded). If the fix needs a new commit, or the run is otherwise lost, run
the Release workflow manually (*Actions → Release → Run workflow*, branch
`main`) with **tag** `vX.Y.Z`: it checks that the input looks like a version,
that the release is still a draft and that the tag's commit is on `main` (a
tag can name any commit; only reviewed, tested ones are released), then
builds, signs and publishes that
tag's commit exactly like the original run (no `edge`/`sha-` image tags, so
those keep pointing at `main`). It moves `latest`, `X.Y` and `X` to that
release, so use it for the newest release only. Do not delete the tag:
release-please would not create it again.

`make snapshot` (and CI's `release-snapshot` job, on pull requests that touch
Go, web or chart files, in the merge queue and on `main`) runs the same
GoReleaser build without signing or uploading. To check that a
release is reproducible, check out its tag, build `web/dist` with
`make web` (same Node major), and run GoReleaser at the version in
`tools/images.Dockerfile` with `release --clean --skip=publish,sign,sbom`
(no token needed): the archive lines of `dist/checksums.txt` match the
release's `checksums.txt`. (The SBOMs carry their creation time.)

Every push to `main` also runs `image`, which publishes `edge` and
`sha-<short>` (version `edge-<short sha>`).

## 8. Verifying releases

Install [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
(v2.6+ or v3) and the [GitHub CLI](https://cli.github.com/). The signing
identity is the Release workflow on `main`:

```sh
IDENTITY='^https://github\.com/HBTGmbH/hush/\.github/workflows/release\.yml@refs/heads/main$'
ISSUER='https://token.actions.githubusercontent.com'
```

**Binaries:** download the archive, `checksums.txt` and
`checksums.txt.sigstore.json` from the release, then:

```sh
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER"
sha256sum --ignore-missing -c checksums.txt     # macOS: shasum -a 256 --ignore-missing -c checksums.txt
gh attestation verify hush_0.1.0_linux_amd64.tar.gz --repo HBTGmbH/hush
```

**Image:**

```sh
cosign verify ghcr.io/hbtgmbh/hush:0.1.0 \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER"
gh attestation verify oci://ghcr.io/hbtgmbh/hush:0.1.0 --repo HBTGmbH/hush
docker buildx imagetools inspect ghcr.io/hbtgmbh/hush:0.1.0 --format '{{ json .SBOM }}'   # BuildKit SBOM
```

Pin the digest that `cosign verify` reports (`ghcr.io/hbtgmbh/hush@sha256:…`)
in deployments.

**Helm chart** (the OCI artifact; the release asset `hush-0.1.0.tgz` is the
same file and covered by `checksums.txt`):

```sh
cosign verify ghcr.io/hbtgmbh/charts/hush:0.1.0 \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER"
gh attestation verify oci://ghcr.io/hbtgmbh/charts/hush:0.1.0 --repo HBTGmbH/hush
helm pull oci://ghcr.io/hbtgmbh/charts/hush --version 0.1.0   # prints the digest
```

## 9. Things only GitHub can verify

These cannot be tested locally; check them after the first pushes:

- the first release PR, tag, draft → published release, assets and signature;
- GHCR publishing, package visibility and `cosign verify` against GHCR, for
  the image and the chart (`helm push` with `GITHUB_TOKEN` to the
  `charts/hush` package, its signature and attestation);
- the chart job's kind cluster on the runner, including NetworkPolicy
  enforcement in the bundled-Valkey install (verified locally only with the
  policies off, see CONTRIBUTING.md);
- the cache split: pull requests and the merge queue only restore, pushes to
  `main` (and nightly runs) save; the Go caches and the BuildKit scope
  (`ci-hush-<hash>`, with its `buildkit-exported-*` marker) only once per
  dependency set, and the fuzz corpora survive (*Actions → Caches*);
- GoReleaser finding and filling release-please's draft (`use_existing_draft`
  matches the draft by its name, `vX.Y.Z`) and keeping its notes;
- Dependabot auto-merge: the approval counting for the ruleset; with the
  App token, auto-merge enqueueing the PR in the merge queue after the
  checks, the `merge_group` checks reporting for that entry, a digest-only
  refresh being auto-merged, and push workflows running after the merge;
  without the App, the approval plus the "enqueue by hand" comment, and
  whether a `GITHUB_TOKEN` queue entry really starts no `merge_group` runs
  (the reason auto-merge needs the App); a Dependabot update of a grouped
  PR to a major turning auto-merge off and leaving the queue; `vars`
  visible to Dependabot runs;
- the merge queue: the squash commit's message is the PR title, and the
  required checks report on `merge_group`;
- the compose/chart multi-ecosystem Dependabot PR: the `docker` ecosystem
  rewriting `tag: X@sha256:...` in `charts/hush/values.yaml` together with
  `docker-compose.yml` (dependabot-core's docker `FileParser#parse_helm` and
  `SharedFileUpdater#update_helm`), so `scripts/check-version-sync.sh` passes;
- a manual Release run with `tag` (recovery);
- `dorny/paths-filter` on pull requests (docs-only PRs skip every CI job
  and `ci-ok` passes);
- the test report (`test-summary/action`) in the job summary;
- Dependabot picking up `tools/go.mod`, `tools/kube-linter/go.mod`,
  `tools/images.Dockerfile` and the composite actions in `.github/actions/`;
- attestations (`gh attestation verify`);
- the Scorecard publication (badge) and the code scanning uploads;
- the e2e suite against the runner's Chrome, and Compose on the runner.
