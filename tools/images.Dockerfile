# Never built. Container images and tool versions that CI uses outside a
# Dockerfile, kept here so Dependabot (docker ecosystem) updates them. CI
# reads a line by its stage name through .github/actions/pins; the
# Go-based tools live in tools/go.mod instead.
#
# Images that CI runs are pinned by digest. For the others only the tag
# matters: it is the version an action downloads (golangci-lint, GoReleaser,
# Trivy, zizmor).
FROM docker.io/moby/buildkit:v0.35.2@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c AS buildkit
FROM ghcr.io/hadolint/hadolint:v2.17.0@sha256:fcfb13bca1f605f3eb57d6afe57feb3451d1d4cbdfee1d3bdeeb3e7275b0f569 AS hadolint
FROM docker.io/golangci/golangci-lint:v2.16.0 AS golangci-lint
FROM docker.io/goreleaser/goreleaser:v2.20.6 AS goreleaser
FROM docker.io/aquasec/trivy:0.77.0 AS trivy
FROM ghcr.io/zizmorcore/zizmor:1.33.1 AS zizmor
