.PHONY: all build web server web-stub test test-all test-go test-web e2e dev snapshot clean

all: build

web/node_modules: web/package.json web/package-lock.json
	npm --prefix web ci --ignore-scripts
	@touch web/node_modules

web: web/node_modules
	npm --prefix web run build

# `make server VERSION=1.2.3` sets what `hush -version` prints.
VERSION ?= dev

server:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o bin/hush ./cmd/hush

build: web server

# Placeholder web/dist/index.html, so Go builds, tests and linters run without
# a frontend build (CI's Go jobs use it). Never replaces a real build; release
# builds (.goreleaser.yaml) refuse it.
web-stub:
	@test -e web/dist/index.html || { mkdir -p web/dist && echo '<!doctype html><!-- hush-web-stub --><html lang="en"><head><meta charset="utf-8"><title>Hush</title></head><body></body></html>' > web/dist/index.html; }

test: test-go test-web

test-all: test e2e

test-go:
	go vet ./...
	go test -race ./...

test-web: web/node_modules
	npm --prefix web run typecheck
	npm --prefix web test

# End-to-end suite: Playwright drives the real UI in Google Chrome against four
# real server instances (see web/playwright.config.ts and web/e2e/configs/).
e2e: web/node_modules
	npm --prefix web run test:e2e

# Backend with the mock OIDC provider; run `npm --prefix web run dev` alongside for hot reload.
dev:
	go run ./cmd/hush -config examples/dev.yaml -debug

# Release dry run into dist/: what the Release workflow publishes, unsigned.
# GoReleaser at the version CI uses (tools/images.Dockerfile); the SBOMs need
# syft on PATH and are skipped without it.
GORELEASER_VERSION = $(shell sed -nE 's/^FROM [^ ]+:(v[0-9.]+) AS goreleaser$$/\1/p' tools/images.Dockerfile)
snapshot: web
	go run github.com/goreleaser/goreleaser/v2@$(GORELEASER_VERSION) release --snapshot --clean \
	  --skip=sign$$(command -v syft >/dev/null || echo ,sbom)

clean:
	rm -rf bin dist dist-chart web/dist
