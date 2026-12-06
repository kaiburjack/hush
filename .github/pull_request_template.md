<!--
The PR title becomes the squash commit message and feeds release-please, so it
must be a Conventional Commit, e.g. "feat(cli): add --qr output" or
"fix!: reject legacy links" (the pr-title check enforces this).
Security issues: do not open a PR; report privately (see SECURITY.md).
-->

## What and why

## How it was tested

- [ ] `go test -race ./...`, `golangci-lint run ./...`
- [ ] `npm --prefix web run typecheck && npm --prefix web test`
- [ ] `npm --prefix web run test:e2e` (UI or server behaviour changes)
- [ ] Docs, config examples and `docs/DESIGN.md` updated where behaviour changed

## Notes for reviewers

<!-- Breaking changes, migrations, security considerations, follow-ups. -->
