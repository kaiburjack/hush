# Never built. Container images and tool versions that CI uses outside a
# Dockerfile, kept here so Dependabot (docker ecosystem) updates them. CI
# reads a line by its stage name through .github/actions/pins; the
# Go-based tools live in tools/go.mod instead.
#
# Images that CI runs are pinned by digest. For the others only the tag
# matters: it is the version an action downloads (golangci-lint, GoReleaser,
# Trivy, zizmor).
FROM docker.io/moby/buildkit:v0.35.1@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c AS buildkit
FROM ghcr.io/hadolint/hadolint:v2.16.1@sha256:e34c5043282e5d76212d5aff8e0cf002fb9348d6ccf19bd487b4a4675a16ff6d AS hadolint
FROM docker.io/golangci/golangci-lint:v2.15.0 AS golangci-lint
FROM docker.io/goreleaser/goreleaser:v2.20.5 AS goreleaser
FROM docker.io/aquasec/trivy:0.77.0 AS trivy
FROM ghcr.io/zizmorcore/zizmor:1.33.1 AS zizmor
