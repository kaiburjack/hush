# Changelog

## 0.1.0 (2026-12-07)


### Features

* add a password generator to the web UI and CLI ([43b4dfb](https://github.com/kaiburjack/hush/commit/43b4dfb7cfb78f45b6c7e566e7b3a925d6e0d17e))
* harden storage, request replies and release tooling ([b9da5d9](https://github.com/kaiburjack/hush/commit/b9da5d9049efcb3416aa912187e6a681cfa3d0b0))
* initial release of Hush ([bc7c7c6](https://github.com/kaiburjack/hush/commit/bc7c7c66b56bc69cfb757d45d62a9f21c47906c0))
* installable app with an offline page ([b036c3f](https://github.com/kaiburjack/hush/commit/b036c3fc6801fa226e7848faefb9959efcfd45cf))


### Bug Fixes

* **ci:** save the Go and npm caches, fix the Lint job and flaky tests ([c4185a6](https://github.com/kaiburjack/hush/commit/c4185a68fd4263bb9baf3f6e9587c5e90de27753))
* **ci:** tolerate Linux-only Permissions-Policy warnings; publish to the owner's GHCR ([002b03a](https://github.com/kaiburjack/hush/commit/002b03af13f4f3d95356bfa296058f7fccb86992))
* **deps:** update github.com/zeebo/xxh3 to v1.2.0 ([03bce38](https://github.com/kaiburjack/hush/commit/03bce3811f303bcd19686354f120cd5c41d3cdf1))
* **server:** harden what CodeQL flagged in logging, escaping and records ([dd96d5a](https://github.com/kaiburjack/hush/commit/dd96d5a22c79650c28df2554d50aa636dd92a41d))
* **web:** keep no secret IDs in browser storage ([3979764](https://github.com/kaiburjack/hush/commit/3979764c31c0e1dcbdd6ae41ff64c23183604420))
* **web:** no overflow with wide fonts on small phones; no inbox shift on slow loads ([a71e32c](https://github.com/kaiburjack/hush/commit/a71e32ccc222dfa9c550547b14e1e8e75c848a1d))


### Performance

* prerender each page's first view; embed the config and stylesheet ([f5297fa](https://github.com/kaiburjack/hush/commit/f5297fa949e3f39f8cce156719a890a45990acec))
* **web:** run the app on Preact ([a951e75](https://github.com/kaiburjack/hush/commit/a951e7576e224184ca86d1e916698a434b562e7a))
