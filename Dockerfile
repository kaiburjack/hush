# Hush server image: FROM scratch with nothing but a static Go binary, CA
# certificates and an empty data directory. No shell, no package manager, no
# libc. Runs as an unprivileged numeric UID.
#
# All base images are pinned by tag and multi-arch index digest, directly in
# the FROM lines so that Dependabot can update them. Refresh by hand with:
#   crane digest docker.io/library/node:26-alpine   (etc.)
# Keep the Node major in step with .nvmrc and the Go version with go.mod
# (scripts/check-version-sync.sh enforces both). No `# syntax=` line: the
# Dockerfile frontend built into BuildKit is used, which CI and the release
# pin by digest (tools/images.Dockerfile), so Dependabot updates it.

# The build stages run on the build machine's platform and cross-compile for
# the target (TARGETOS/TARGETARCH), so multi-arch builds need no emulation:
# the frontend is platform-independent and Go cross-compiles a pure-Go binary.

# Version for `hush -version` and the image label.
ARG VERSION=dev

# ---- frontend ----
FROM --platform=$BUILDPLATFORM docker.io/library/node:26-alpine@sha256:454d0b047f8c94058fee4e5c4c05c6ff84eb61989321c334cbb6f343f295a9eb AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
# --ignore-scripts: no dependency lifecycle scripts run during the build.
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY web/ ./
# The passphrase word list lives with the Go code (hush-cli embeds it); the web build
# turns it into a lazily loaded chunk (web/vite.config.ts).
COPY internal/passgen/eff_large_wordlist.txt /src/internal/passgen/
RUN npm run build

# ---- server ----
FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS server
# The golang:alpine image ships ca-certificates (needed for outbound TLS:
# OIDC, SMTP, S3, webhooks); fail early if that ever changes.
RUN test -s /etc/ssl/certs/ca-certificates.crt
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
COPY --from=web /src/web/dist ./web/dist
# Fully static, reproducible binary: no cgo, no VCS stamping, no build ID,
# pure-Go DNS/user lookups. VERSION is printed by `hush -version` and in the
# startup log line (release builds pass the tag without its "v").
# Not PIE on purpose: with CGO_ENABLED=0, Go's -buildmode=pie links a dynamic
# executable that needs /lib/ld-*.so (absent here); a static-pie would need
# cgo, a C cross toolchain and a libc linked in.
ARG VERSION
ARG TARGETOS TARGETARCH
ENV CGO_ENABLED=0
# The static checks: the build settings must record CGO_ENABLED=0, and ldd
# must not see a dynamic binary (meaningful for native builds).
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false -tags netgo,osusergo \
      -ldflags="-s -w -buildid= -X main.version=${VERSION}" -o /out/hush ./cmd/hush \
 && go version -m /out/hush > /tmp/buildinfo \
 && grep -Eq '^[[:space:]]+build[[:space:]]+CGO_ENABLED=0$' /tmp/buildinfo \
 && if ldd /out/hush >/dev/null 2>&1; then echo "hush is dynamically linked" >&2; exit 1; fi
# The runtime file system, staged with its final owners, modes and mtimes and
# copied as one layer:
# * COPY --chmod is not applied to directories by every builder (Buildah
#   leaves /data at 0755).
# * Fixed mtimes keep the layer reproducible: SOURCE_DATE_EPOCH (BuildKit
#   passes it from the build environment; elsewhere use --build-arg), or
#   without it the Unix epoch.
# * LICENSE and NOTICE (the EFF wordlist the web app serves, CC BY 3.0 US) go
#   to /usr/share/doc/hush.
# * The binary is root-owned and read-only; /data (SQLite and the disk file
#   store by default, mount a volume here) is the runtime user's alone.
ARG SOURCE_DATE_EPOCH
RUN mkdir -p /rootfs/etc/ssl/certs /rootfs/data /rootfs/usr/share/doc/hush \
 && cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ \
 && cp /out/hush /rootfs/hush \
 && cp LICENSE NOTICE /rootfs/usr/share/doc/hush/ \
 && chown -R 0:0 /rootfs \
 && chown 65532:65532 /rootfs/data \
 && chmod 0755 /rootfs /rootfs/etc /rootfs/etc/ssl /rootfs/etc/ssl/certs \
 && chmod 0755 /rootfs/usr /rootfs/usr/share /rootfs/usr/share/doc /rootfs/usr/share/doc/hush \
 && chmod 0644 /rootfs/etc/ssl/certs/ca-certificates.crt /rootfs/usr/share/doc/hush/LICENSE /rootfs/usr/share/doc/hush/NOTICE \
 && chmod 0555 /rootfs/hush \
 && chmod 0700 /rootfs/data \
 && find /rootfs -exec touch -d "@${SOURCE_DATE_EPOCH:-0}" {} +

# ---- runtime ----
FROM scratch
COPY --from=server /rootfs/ /
# No path defaults in ENV (they would override the config file): the
# defaults data/hush.db and data/files resolve against the working
# directory, so they land on /data.
WORKDIR /
USER 65532:65532
EXPOSE 1337
STOPSIGNAL SIGTERM
# The binary checks its own database and file store (no shell needed). The
# check is its own process: it finds the config through HUSH_CONFIG only, not
# through the server's `-config` argument, so containers must pass the config
# file as HUSH_CONFIG.
HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 CMD ["/hush", "-health-check"]
# OCI labels. Release builds also set revision and created (the commit's
# date) through docker/metadata-action (.github/workflows/release.yml).
ARG VERSION
LABEL org.opencontainers.image.title="hush" \
      org.opencontainers.image.description="End-to-end encrypted secret sharing" \
      org.opencontainers.image.source="https://github.com/HBTGmbH/hush" \
      org.opencontainers.image.url="https://github.com/HBTGmbH/hush" \
      org.opencontainers.image.licenses="MIT AND CC-BY-3.0-US" \
      org.opencontainers.image.version="${VERSION}"
ENTRYPOINT ["/hush"]
