# Contributing to Hush

Thanks for helping! Bug reports, fixes, docs and features are all welcome.
For anything larger than a small fix, please open an issue first so we can
agree on the approach. Security issues go through private reporting, never a
public issue: see [SECURITY.md](SECURITY.md).

By participating you agree to the [code of conduct](CODE_OF_CONDUCT.md).
Contributions are licensed under the [MIT License](LICENSE). No CLA and no
DCO sign-off are required.

## Development setup

You need:

- **Go**: at least the version in `go.mod` (`go` downloads it automatically
  with the default `GOTOOLCHAIN=auto`); CI and the image use the
  Dockerfile's `golang` version;
- **Node.js**: the major version in `.nvmrc` (`nvm use`), with npm;
- **Google Chrome**: for the Playwright end-to-end suite (it uses the
  installed Chrome; no `playwright install` needed);
- optional: Docker or Podman for the image and the Compose example;
  [golangci-lint](https://golangci-lint.run/) v2, hadolint and
  [zizmor](https://docs.zizmor.sh/) for the linters (CI's versions are in
  `tools/images.Dockerfile`), shellcheck, yamllint and jq (CI uses the
  versions preinstalled on its GitHub runner image, not pinned; jq is needed
  by `scripts/check-version-sync.sh`); kind and kubectl for the chart's
  cluster test.

The other tools (actionlint, gitleaks, gotestsum, go-test-coverage,
govulncheck, helm, helm-unittest, helm-docs, kubeconform, kube-linter) are
pinned in `tools/go.mod` (kube-linter: `tools/kube-linter/go.mod`) and run
with `go tool -modfile=tools/go.mod <tool>`: no install step, and the same
versions as CI.

```sh
npm --prefix web ci --ignore-scripts   # dependencies; never run their install scripts
make build                             # web/dist + bin/hush
make dev                               # backend with the mock OIDC provider (examples/dev.yaml)
npm --prefix web run dev               # optional: Vite with hot reload on :5173
```

`web/embed.go` embeds `web/dist`, so Go builds need a frontend build first.
For Go-only work, `make web-stub` writes a placeholder `web/dist/index.html`
(it never overwrites a real build; release builds refuse it).

Where things are: see [Project layout](README.md#project-layout) in the
README. In short, `cmd/` holds the server and CLI, `internal/` the packages,
`web/` the frontend and its e2e suite, `charts/hush` the Helm chart,
`testdata/` the shared crypto vectors, `tools/` the pinned CI tools and
`scripts/` the chart and Compose checks.

## Tests and linters

```sh
make test                                           # go vet, go test -race, tsc, vitest
go tool -modfile=tools/go.mod gotestsum -- -race -shuffle=on -coverprofile=coverage.out ./...
go tool -modfile=tools/go.mod go-test-coverage --config .testcoverage.yml   # coverage gate
golangci-lint run ./...                             # Go lint (.golangci.yml)
go tool -modfile=tools/go.mod govulncheck ./...     # known vulnerabilities in called code
make e2e                                            # Playwright e2e (builds everything)
npm --prefix web run test:perf                      # Core Web Vitals + Lighthouse only; after make e2e (needs its bin/hush-smtp-sink)
scripts/compose-smoke.sh                            # Compose stack + CLI round trip (project hush-smoke-<pid>)
make snapshot                                       # release dry run (GoReleaser) into dist/
```

CI runs all of these (the `perf` e2e project nightly). The lint policy:
golangci-lint only enables linters that find bugs or security issues, with
gosec on test files too. Fix findings; silence a genuine false positive at its
site with `//nolint:<linter> // <reason>`, never by disabling a rule.

Rules for tests:

- Every Go test and subtest calls `t.Parallel()`, or says why it can't with
  a `// Not parallel: <reason>.` comment (tparallel rejects mixing the two
  within one test).
- A bug fix comes with a regression test that fails without the fix.
- UI changes must not shift the layout and must work on phones: the e2e
  suite measures layout shift (CLS) in every state and runs the mobile specs
  in the `phone-320`, `phone-390` and `tablet-768` projects; extend them for
  new states and screens.
- Crypto or protocol changes keep the vectors in `testdata/` passing (Go
  and TypeScript check the same files), add vectors for new formats, and
  update `docs/DESIGN.md`.
- Password generator changes (alphabets, limits, draws, entropy) go into
  `internal/passgen` and `web/src/lib/passgen.ts` together, with
  `testdata/passgen-vectors.json` updated; both suites check it. The EFF
  wordlist is pinned by SHA-256 on both sides: don't edit it.
- Statement coverage of the Go tests must stay at or above the total in
  `.testcoverage.yml`. Raise it when coverage grows; don't lower it to merge.

Fuzzing: the `Fuzz*` targets run nightly for a few minutes each, with a
rolling corpus. Run one locally with

```sh
go test -run='^$' -fuzz='^FuzzJSONEndpoints$' -fuzztime=2m ./internal/server
```

A failing input is written to `<package>/testdata/fuzz/<target>/`; commit it
with the fix, it then runs as a regression test in every `go test`. The
nightly job uploads crashers as an artifact.

### Security rules

- Never log secret IDs, keys, tokens or plaintext: log
  `events.Fingerprint(id)` instead (the audit log, webhooks and metrics do
  the same).
- API errors use the codes documented in `docs/DESIGN.md` (section 2); add
  a new one there first. The web app shows errors by code, translated.
- The server sandboxes itself after startup (Landlock and seccomp,
  `internal/sandbox`). When the server opens a new file or directory after
  startup, add it to `sandbox.FromConfig` and to DESIGN section 2.6.1, and
  check on Linux with `go test ./internal/sandbox ./cmd/hush`.

### Languages

The web app ships English and German, and every user-visible string is in
both catalogs (`web/src/i18n/en/`, `web/src/i18n/de/`; the compiler rejects
a missing key). German uses the formal "Sie". Server error codes are mapped
to translated messages, never shown raw.

### API compatibility

During a rolling update, and for as long as a tab stays open afterwards, the
previous release's web UI (and older `hush-cli` builds) call the new API. So:

- API changes are additive: new endpoints, new optional request fields, new
  response fields. Clients ignore response fields they don't know.
- A renamed or removed field or endpoint, or a changed meaning, stays supported
  for at least one minor release, next to its replacement. Note the removal in
  the changelog when it happens.
- Crypto formats are versioned, and old versions stay readable for as long as
  data in them can exist. Write the new version, keep decoding the old one, and
  add test vectors for both in `testdata/`. Versions today (DESIGN §1): the secret
  envelope's first byte (`0x01`) plus `"v": 1` in its encrypted metadata, which also
  versions the file stream (§1.3 has no version byte of its own: its parameters
  travel in that metadata); the request key format's first byte (`0x02`; requests
  are short-lived, so v1 was dropped with the switch to post-quantum keys);
  `"v"` in browser-stored records (request keys, receipts) and in the audit log.
- `X-Hush-Build` and `/api/config` `build` identify the UI bundle. An open tab
  offers a reload when they change, but it may still make calls before the user
  reloads.
- Every API change updates `docs/openapi.yaml` in the same change: routes,
  parameters, request and response fields, statuses and error codes, headers.
  The contract test (`internal/server/openapi_test.go`, part of `go test ./...`)
  fails when a server route is missing from the spec or the other way round,
  when traffic does not match it, or when a documented status is never
  exercised (provoke it in the test, or add it to `contractAllowlist` with a
  reason). Fields are deprecated there (`deprecated: true`) before they go.

### Workflows, secrets and licences

Workflow changes are checked with zizmor (pedantic persona), actionlint,
shellcheck, hadolint and yamllint; versions pinned in several places must
agree; gitleaks scans the whole git history for secrets:

```sh
zizmor --persona pedantic .github/
go tool -modfile=tools/go.mod actionlint
git ls-files -z -- '*.sh' | xargs -0 shellcheck   # every shell script, as CI
hadolint Dockerfile examples/compose/seaweedfs.Dockerfile tools/images.Dockerfile
yamllint --strict .
scripts/check-version-sync.sh    # Go (also tools/), Node, compose vs chart images, release version
go tool -modfile=tools/go.mod gitleaks git --redact .
```

- **gitleaks false positive** (a test key, a documented example): add the
  narrowest allowlist to `.gitleaks.toml`, i.e. a regex for the exact value
  plus the path of the file that uses it, with a description. Never allow a
  whole rule or directory, and never commit a real secret "to fix later":
  it stays in the history.
- **Licences:** Trivy (`trivy.yaml`, the CI `deps` job) fails on forbidden,
  restricted (e.g. GPL) and unclassifiable licences of the Go modules and
  the web app's runtime npm packages, and on fixable HIGH/CRITICAL
  vulnerabilities. Check locally with `go mod download && trivy fs .`. A
  dual-licensed package is allowed in `.trivyignore.rego` with the licence
  Hush uses it under.

Every action is pinned to a full commit SHA with a `# vX.Y.Z` comment, jobs
get minimal `permissions`, checkouts use `persist-credentials: false`,
untrusted values reach `run:` scripts only through `env:`, and caches are
saved only on `main` (never in the Release workflow). Repeated setup lives
in the composite actions in `.github/actions/` (`setup`: Go, Node and their
caches; `cache`: restore everywhere, save only on `main`; `pins`: versions
from `tools/images.Dockerfile`).

### Helm chart

```sh
scripts/chart-lint.sh   # per values variant: helm lint --strict, kubeconform -strict
                        # (three Kubernetes minors + CRD schemas), kube-linter
                        # (.kube-linter.yaml); then helm-unittest and a helm-docs
                        # freshness check of charts/hush/README.md
go tool -modfile=tools/go.mod helm-docs --chart-search-root charts/hush   # regenerate the README

# In a kind cluster with the image loaded (CI does the same, see the chart job):
scripts/chart-smoke.sh charts/hush/ci/valkey-values.yaml \
  --set image.repository=hush --set image.tag=dev --set image.pullPolicy=Never
```

`chart-smoke.sh` only runs when the current kube context is a kind cluster
(`kind-*`), or against a context you name with `--kube-context` (or
`KUBE_CONTEXT`); it prints the context, refuses a namespace that already
exists and only deletes what it created.

New values need a schema entry (`values.schema.json`), a helm-unittest case
in `charts/hush/tests/` and a regenerated README (`helm-docs`, from
`README.md.gotmpl`). `scripts/chart-smoke.sh` installs the chart, runs
`helm test` and a hush-cli round trip; it runs for every
`charts/hush/ci/*-values.yaml` file in CI. With bundled Valkey and
`networkPolicy.enabled`, it also checks that a pod without Hush's labels
gets no connection to Valkey (with the helm test's curl image); where that
pod gets through, the cluster may not enforce NetworkPolicies, so it only
warns, unless `NETPOL_CHECK=require` (CI) makes that a failure
(`NETPOL_CHECK=off` skips it). kind on a Podman machine (macOS) does not
enforce NetworkPolicies statefully (replies are dropped), so add
`--set networkPolicy.enabled=false` there; CI runs with them on.

## Commit messages and pull requests

We squash-merge, and the **PR title becomes the commit message**.
[release-please](https://github.com/googleapis/release-please) derives
versions and the changelog from those messages, so PR titles must follow
[Conventional Commits](https://www.conventionalcommits.org/):

```
<type>[(scope)][!]: <description>

feat(cli): add --qr output              → minor release (pre-1.0: minor)
fix(server): reject empty upload token  → patch release
feat!: drop the v1 link format          → breaking (pre-1.0: minor)
docs: explain the S3 setup              → no release
```

Types: `feat`, `fix`, `perf`, `revert`, `deps` (released) and `docs`,
`refactor`, `test`, `build`, `ci`, `chore`, `style` (not released). The
`pr-title` check enforces the format.

In the PR: describe what and why, how you tested it, and update the README,
the config examples and `docs/DESIGN.md` when behaviour changes. UI changes
must not cause layout shifts and must work on phones (the e2e suite checks
both).

## Dependencies

Dependabot proposes updates weekly (with a cooldown) for every pin: Go
modules, npm, actions (also in `.github/actions/`), the Dockerfiles' base
images, the compose and chart images, the CI tools in `tools/go.mod` and the
images and tool versions in `tools/images.Dockerfile`. Groups bundle minor
and patch updates; a major gets a PR of its own (except in the compose/chart
image group, whose copies must move together). Patch and minor updates, and
digest-only refreshes of an image (same tag, new digest), are approved by
the "Dependabot auto-merge" workflow and, with the repository's GitHub App,
set to auto-merge, so they land through the merge queue once the required
checks pass (without the App a maintainer enqueues them,
[docs/REPOSITORY_SETUP.md](docs/REPOSITORY_SETUP.md) section 3a); majors
need a review.

The chart's own image pins in `charts/hush/values.yaml` (Valkey, the test
pod's curl) are written as `tag: X@sha256:...`: Dependabot's `docker`
ecosystem rewrites tag and digest together in that form (it would not touch
a separate `digest:` key). `scripts/check-version-sync.sh` requires the same
references in `examples/compose/docker-compose.yml`.

What Dependabot can't bump:

- `.nvmrc`: when the Node major in the Dockerfile's `node:<major>-alpine`
  changes, update `.nvmrc` in the same PR (`scripts/check-version-sync.sh`
  fails until both agree; the PR then needs a human).
- go.mod's `go` line: the Dockerfile's `golang:<version>-alpine` is the Go
  version of the image and of CI (Dependabot bumps its patch releases); a
  new Go minor there needs the `go` line raised to it in the same PR.
- The kubeconform schema commits and `KUBE_VERSIONS` in
  `scripts/chart-lint.sh`: bump them when a Kubernetes minor is released.

`modernc.org/libc` and `modernc.org/memory` must stay at the versions
`modernc.org/sqlite` requires; update them only together with sqlite. New
dependencies need a good reason: Hush is security software, and every
dependency is attack surface. Their licences must pass the Trivy check.

## Releases

Maintainers merge the release PR that release-please keeps up to date; the
Release workflow then tags, builds (GoReleaser, `.goreleaser.yaml`), signs
and publishes everything. `make snapshot` builds the same artifacts locally,
unsigned. See [docs/REPOSITORY_SETUP.md](docs/REPOSITORY_SETUP.md).
