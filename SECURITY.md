# Security policy

Hush exists to keep secrets secret, so we take vulnerability reports seriously
and are grateful for them.

## Reporting a vulnerability

**Please do not open a public issue, pull request or discussion.** Report
privately through GitHub's private vulnerability reporting:

<https://github.com/HBTGmbH/hush/security/advisories/new>
(repository → *Security* → *Report a vulnerability*)

Please include the affected version (`hush -version`, `hush-cli version` or
the image digest), the configuration that matters (with secrets removed), a
description of the impact and steps or a proof of concept to reproduce it.
Never include real secret links, keys or tokens.

What to expect:

- an acknowledgement within a few working days;
- an assessment and, for confirmed issues, a fix plan; we keep you updated in
  the advisory;
- coordinated disclosure: we publish a GitHub security advisory (with a CVE
  where appropriate) together with the fixed release, and credit you unless
  you prefer not to be named.

## Supported versions

Hush is pre-1.0. Security fixes go into the **latest release** only; please
upgrade to it before reporting. The `edge` image tracks `main` and is not a
supported release.

| Version | Supported |
|---|---|
| latest release | yes |
| older releases | no |
| `edge` / `main` | best effort |

## Scope

In scope:

- the server (`cmd/hush`, `internal/`), the web app (`web/`) and the CLI
  (`cmd/hush-cli`), including their cryptography (`docs/DESIGN.md`);
- the container image `ghcr.io/hbtgmbh/hush` and the release artifacts
  (binaries, checksums, signatures, SBOMs, provenance);
- the example deployment in `examples/compose/`, where a default makes a
  deployment insecure;
- this repository's GitHub Actions workflows (supply-chain issues).

Out of scope:

- issues that need a compromised server, browser or client machine, or a
  malicious operator (see "Security model" in the README for what Hush does
  and does not protect against);
- the limitations documented in the README (for example, ciphertext length
  revealing the approximate plaintext length);
- denial of service by sheer traffic volume, missing rate limits on
  deployments that disabled them, and findings from automated scanners
  without a demonstrated impact;
- `cmd/hush-smtp-sink`, a development tool that is not released;
- third-party dependencies, unless Hush uses them in a vulnerable way (please
  report those upstream, too).

## Verifying what you run

Releases and images are signed keylessly with Sigstore and carry build
provenance; see "Verifying releases" in the README.
