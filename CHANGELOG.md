# Changelog

All notable changes to TacLab (`taclabd`) are documented here.

## [Unreleased]

## [1.6.8] — 2026-12-28

Dependabot dependency refreshes only: `golang.org/x/crypto` 0.62.0 ([#209](https://github.com/hilather/go-lab-tacacs-mcp/pull/209)), `actions/upload-pages-artifact` 5.0.1 ([#210](https://github.com/hilather/go-lab-tacacs-mcp/pull/210)), and operator UI and its test tooling ([#211](https://github.com/hilather/go-lab-tacacs-mcp/pull/211)–[#215](https://github.com/hilather/go-lab-tacacs-mcp/pull/215)). No TACACS+, RADIUS, REST, MCP or configuration change is intended. This is **not** a RADIUS completeness release. `system.build.get` RADIUS `conformance_status` stays **`partial`**.

### Security / toolchain

- `golang.org/x/crypto` 0.61.0 → 0.62.0 ([#209](https://github.com/hilather/go-lab-tacacs-mcp/pull/209)). `go.mod`/`go.sum` only; no other Go module moved (`golang.org/x/text` stays 0.45.0, `golang.org/x/sync` 0.25.0, `golang.org/x/sys` 0.51.0). TacLab imports `x/crypto/argon2` and `x/crypto/md4`; it does not import `x/crypto/ssh`.
- Actions: `actions/upload-pages-artifact` v5.0.0 → v5.0.1 in `pages.yml` (SHA-pinned, [#210](https://github.com/hilather/go-lab-tacacs-mcp/pull/210)).

### Changed

- Operator UI runtime dependencies (bundled into the embedded SPA): `@tanstack/react-query` 5.108.7 → 5.108.9 ([#214](https://github.com/hilather/go-lab-tacacs-mcp/pull/214)), with `@tanstack/query-core` 5.108.7 → 5.108.9. Patch refresh; no UI behavior change intended.
- Web development and test tooling (dev/test dependencies; `vite` only affects how the SPA bundle is built, and none of these packages is in the runtime image): `eslint` 10.16.0 → 10.17.0 ([#211](https://github.com/hilather/go-lab-tacacs-mcp/pull/211)), `@types/react` 19.3.3 → 19.3.4 ([#212](https://github.com/hilather/go-lab-tacacs-mcp/pull/212)), `vite` 8.4.3 → 8.4.5 ([#213](https://github.com/hilather/go-lab-tacacs-mcp/pull/213); lockfile `rolldown` 1.4.0 → 1.5.1 moves with it), `typescript-eslint` 8.75.0 → 8.76.0 ([#215](https://github.com/hilather/go-lab-tacacs-mcp/pull/215)).

## [1.6.7] — 2026-12-21

Dependabot dependency refreshes only: MCP Go SDK 1.9.1 ([#200](https://github.com/hilather/go-lab-tacacs-mcp/pull/200)), `golang.org/x/text` 0.45.0 ([#201](https://github.com/hilather/go-lab-tacacs-mcp/pull/201)), `golang.org/x/crypto` 0.61.0 ([#202](https://github.com/hilather/go-lab-tacacs-mcp/pull/202)), and operator UI and its test tooling ([#203](https://github.com/hilather/go-lab-tacacs-mcp/pull/203)–[#207](https://github.com/hilather/go-lab-tacacs-mcp/pull/207)). No TACACS+, RADIUS, REST, MCP or configuration change is intended. This is **not** a RADIUS completeness release. `system.build.get` RADIUS `conformance_status` stays **`partial`**.

### Security / toolchain

- MCP Go SDK **1.9.0** → **1.9.1** ([#200](https://github.com/hilather/go-lab-tacacs-mcp/pull/200)). `go.mod`/`go.sum` only. Upstream's patch release fixes a v1.9.0 regression where JSON integer tool arguments written in fractional or scientific notation (such as `3.0` or `1e2`) failed to unmarshal into Go integer struct fields. That fix is in the SDK's typed tool wrapper; TacLab registers tools with the low-level Server.AddTool API.
- `golang.org/x/text` 0.44.0 → 0.45.0 ([#201](https://github.com/hilather/go-lab-tacacs-mcp/pull/201)). `go.mod`/`go.sum` only. TacLab imports `x/text/secure/precis` (username and configuration normalization).
- `golang.org/x/crypto` 0.60.0 → 0.61.0, which also moves indirect `golang.org/x/sys` 0.50.0 → 0.51.0 ([#202](https://github.com/hilather/go-lab-tacacs-mcp/pull/202)). `go.mod`/`go.sum` only; no other Go module moved (`golang.org/x/sync` stays 0.25.0). TacLab imports `x/crypto/argon2` and `x/crypto/md4`; it does not import `x/crypto/ssh`.

### Changed

- Operator UI runtime dependencies (bundled into the embedded SPA): `@tanstack/react-query` 5.108.6 → 5.108.7 ([#207](https://github.com/hilather/go-lab-tacacs-mcp/pull/207)), with `@tanstack/query-core` 5.108.6 → 5.108.7. Patch refresh; no UI behavior change intended.
- Web development and test tooling (dev/test dependencies; `vite` only affects how the SPA bundle is built, and none of these packages is in the runtime image): `@testing-library/user-event` 14.6.12 → 14.6.15 ([#203](https://github.com/hilather/go-lab-tacacs-mcp/pull/203)), `vite` 8.4.1 → 8.4.3 ([#204](https://github.com/hilather/go-lab-tacacs-mcp/pull/204); lockfile `rolldown` 1.3.4 → 1.4.0 moves with it), `jsdom` 31.0.1 → 31.3.0 ([#205](https://github.com/hilather/go-lab-tacacs-mcp/pull/205)), `typescript-eslint` 8.73.0 → 8.75.0 ([#206](https://github.com/hilather/go-lab-tacacs-mcp/pull/206)).

## [1.6.6] — 2026-12-14

MCP Go SDK 1.9.0 ([#183](https://github.com/hilather/go-lab-tacacs-mcp/pull/183)), including TacLab's preservation of literal `Mcp-Name` comparison (returns HTTP 400 / `-32020` for base64 aliases where the SDK validates names), Go toolchain 1.26.12 ([#199](https://github.com/hilather/go-lab-tacacs-mcp/pull/199)), which fixes the flagged advisories (GO-2026-7052, GO-2026-7051, GO-2026-7049, GO-2026-7037, GO-2026-7039), `golang.org/x/crypto` 0.60.0 ([#191](https://github.com/hilather/go-lab-tacacs-mcp/pull/191)), `actions/setup-node` 7.2.0 ([#192](https://github.com/hilather/go-lab-tacacs-mcp/pull/192)), and Dependabot refreshes for the operator UI and its test tooling ([#193](https://github.com/hilather/go-lab-tacacs-mcp/pull/193)–[#197](https://github.com/hilather/go-lab-tacacs-mcp/pull/197)). No TACACS+, RADIUS, REST or configuration change is intended. This is **not** a RADIUS completeness release. `system.build.get` RADIUS `conformance_status` stays **`partial`**.

### Security / toolchain

- Go toolchain **1.26.11** → **1.26.12** (`go.mod` `toolchain`, Actions `go-version`, Docker `GO_VERSION` / smoke image, docs); go1.26.12 fixes the Go standard library advisories GO-2026-7052, GO-2026-7051, GO-2026-7049 and GO-2026-7037 (net/http) and GO-2026-7039 (mime/multipart) flagged by govulncheck ([#199](https://github.com/hilather/go-lab-tacacs-mcp/pull/199)).
- MCP Go SDK **1.8.0** → **1.9.0** ([#183](https://github.com/hilather/go-lab-tacacs-mcp/pull/183)). TacLab preserves literal `Mcp-Name` comparison and returns HTTP 400 / `-32020` for base64 aliases where the SDK validates names.
- `golang.org/x/crypto` 0.59.0 → 0.60.0 ([#191](https://github.com/hilather/go-lab-tacacs-mcp/pull/191)). `go.mod`/`go.sum` only; no other Go module moved (`golang.org/x/text` stays 0.44.0, `golang.org/x/sync` 0.25.0, `golang.org/x/sys` 0.50.0). TacLab imports `x/crypto/argon2` and `x/crypto/md4`, and `x/text/secure/precis`; it does not import `x/crypto/ssh`, where most of the 0.60.0 changes are.
- Actions: `actions/setup-node` v7.1.0 → v7.2.0 in `ci.yml` (SHA-pinned, [#192](https://github.com/hilather/go-lab-tacacs-mcp/pull/192)).

### Changed

- Operator UI runtime dependencies (bundled into the embedded SPA): `@tanstack/react-query` 5.108.3 → 5.108.6 ([#195](https://github.com/hilather/go-lab-tacacs-mcp/pull/195)), with `@tanstack/query-core` 5.108.3 → 5.108.6. Patch refresh; no UI behavior change intended.
- Web development and test tooling (dev/test dependencies; `vite` and `@vitejs/plugin-react` only affect how the SPA bundle is built, and none of these packages is in the runtime image): `@types/react` 19.3.0 → 19.3.3 ([#193](https://github.com/hilather/go-lab-tacacs-mcp/pull/193)), `@vitejs/plugin-react` 6.3.0 → 6.3.1 ([#194](https://github.com/hilather/go-lab-tacacs-mcp/pull/194)), `@playwright/test` 1.65.1 → 1.65.2 ([#196](https://github.com/hilather/go-lab-tacacs-mcp/pull/196); `playwright` and `playwright-core` 1.65.1 → 1.65.2 move with it), `vite` 8.4.0 → 8.4.1 ([#197](https://github.com/hilather/go-lab-tacacs-mcp/pull/197)).

## [1.6.5] — 2026-12-07

Operator-UI fix for API token creation ([#170](https://github.com/hilather/go-lab-tacacs-mcp/pull/170), fixes [#169](https://github.com/hilather/go-lab-tacacs-mcp/issues/169)), Go toolchain 1.26.11 ([#162](https://github.com/hilather/go-lab-tacacs-mcp/pull/162)), `golang.org/x/crypto` 0.59.0 ([#173](https://github.com/hilather/go-lab-tacacs-mcp/pull/173)), and Dependabot refreshes for the operator UI, its test tooling and release/CI actions ([#163](https://github.com/hilather/go-lab-tacacs-mcp/pull/163), [#164](https://github.com/hilather/go-lab-tacacs-mcp/pull/164), [#168](https://github.com/hilather/go-lab-tacacs-mcp/pull/168), [#174](https://github.com/hilather/go-lab-tacacs-mcp/pull/174)–[#182](https://github.com/hilather/go-lab-tacacs-mcp/pull/182), [#184](https://github.com/hilather/go-lab-tacacs-mcp/pull/184)–[#188](https://github.com/hilather/go-lab-tacacs-mcp/pull/188)). No TACACS+, RADIUS, REST, MCP or configuration change. The only intended TacLab behavior change is the operator-UI token-create fix; the two runtime UI dependency bumps (`@tanstack/react-query`, `react-router-dom`) are upstream patch/minor releases with no intended behavior change. This is **not** a RADIUS completeness release. `system.build.get` RADIUS `conformance_status` stays **`partial`**.

### Fixed

- UI: API token creation omits `Idempotency-Key`, restoring the one-time bearer display and token-table refresh ([#169](https://github.com/hilather/go-lab-tacacs-mcp/issues/169), [#170](https://github.com/hilather/go-lab-tacacs-mcp/pull/170)). The operator UI always sent `Idempotency-Key` on `POST /api/v1/tokens`, but `tokens.create` is deliberately not replayable (ADR 0033: a one-time bearer must never be cached), so the server rejected every UI create with 400 `invalid_argument` ("operation does not support idempotency keys") and the UI could not create a token. The UI no longer generates or sends a key and still sends `If-Match`; the server replay allowlist is unchanged (`tokens.create` still rejects a keyed request). The OpenAPI spec (`api/openapi.json`, generated from `internal/api/rest/openapi.go`) still lists the `Idempotency-Key` parameter on `POST /api/v1/tokens`; that is not corrected in this release (tracked in [#171](https://github.com/hilather/go-lab-tacacs-mcp/issues/171)). A new Playwright spec (`web/e2e/tokens-real-api.spec.ts`) runs a real `taclabd` built from the checkout to cover the create path; it is test-only.

### Security / toolchain

- Go toolchain **1.26.10** → **1.26.11** (`go.mod` `toolchain`, Actions `go-version`, Docker `GO_VERSION` / smoke image, docs); go1.26.11 includes security fixes to cgo, the go command, the compiler, the linker and net/http ([#162](https://github.com/hilather/go-lab-tacacs-mcp/pull/162)).
- `golang.org/x/crypto` 0.58.0 → 0.59.0, which also moves `golang.org/x/text` 0.43.0 → 0.44.0, `golang.org/x/sync` 0.24.0 → 0.25.0 and `golang.org/x/sys` 0.49.0 → 0.50.0 ([#173](https://github.com/hilather/go-lab-tacacs-mcp/pull/173)). TacLab imports `x/crypto/argon2` and `x/crypto/md4`, and `x/text/secure/precis`; it does not import `x/crypto/ssh`, where most of the 0.59.0 changes are.
- Actions: `actions/setup-go` v7.0.0 → v7.1.0 in `ci.yml` (SHA-pinned, [#179](https://github.com/hilather/go-lab-tacacs-mcp/pull/179)); release workflow `docker/login-action` v4.7.0 → v4.8.0 (SHA-pinned, [#163](https://github.com/hilather/go-lab-tacacs-mcp/pull/163)).

### Changed

- Operator UI runtime dependencies (bundled into the embedded SPA): `@tanstack/react-query` 5.104.5 → 5.108.3 ([#168](https://github.com/hilather/go-lab-tacacs-mcp/pull/168), [#182](https://github.com/hilather/go-lab-tacacs-mcp/pull/182)) and `react-router-dom` 7.18.5 → 7.18.7 ([#184](https://github.com/hilather/go-lab-tacacs-mcp/pull/184)). Patch/minor refreshes; no UI behavior change is intended beyond the token-create fix above.
- Web development and test tooling (dev/test dependencies; `vite` and `@vitejs/plugin-react` only affect how the SPA bundle is built, and none of these packages is in the runtime image): `vite` 8.3.5 → 8.4.0 ([#176](https://github.com/hilather/go-lab-tacacs-mcp/pull/176), [#185](https://github.com/hilather/go-lab-tacacs-mcp/pull/185)), `vitest` 5.0.5 → 5.1.2 ([#188](https://github.com/hilather/go-lab-tacacs-mcp/pull/188)), `jsdom` 30.1.3 → 31.0.1 (major, test-only; upstream's 31.0.0 breaking changes are the optional canvas backend moving to `@napi-rs/canvas`, a new CSS engine, and HTML/XML parsing that can pause at blocking scripts; the web tests and CI pass on it; [#174](https://github.com/hilather/go-lab-tacacs-mcp/pull/174)), `@testing-library/jest-dom` 7.0.1 → 8.0.0 (major; its breaking change drops support for vitest versions below 5, which this tree already uses; [#180](https://github.com/hilather/go-lab-tacacs-mcp/pull/180)), `@testing-library/user-event` 14.6.8 → 14.6.12 ([#175](https://github.com/hilather/go-lab-tacacs-mcp/pull/175)), `@playwright/test` 1.64.1 → 1.65.1 ([#177](https://github.com/hilather/go-lab-tacacs-mcp/pull/177)), `@vitejs/plugin-react` 6.2.1 → 6.3.0 ([#164](https://github.com/hilather/go-lab-tacacs-mcp/pull/164)), `eslint` 10.14.0 → 10.16.0 ([#178](https://github.com/hilather/go-lab-tacacs-mcp/pull/178), [#187](https://github.com/hilather/go-lab-tacacs-mcp/pull/187)), `eslint-plugin-react-refresh` 0.5.7 → 0.5.8 ([#186](https://github.com/hilather/go-lab-tacacs-mcp/pull/186)), `typescript-eslint` 8.72.1 → 8.73.0 ([#181](https://github.com/hilather/go-lab-tacacs-mcp/pull/181)).

## [1.6.4] — 2026-11-09

Fix the generated-file drift hook self-test to build and run the generator, verify clean and stale fixtures, and reject generation or git diff failures ([#155](https://github.com/hilather/go-lab-tacacs-mcp/pull/155), closes [#154](https://github.com/hilather/go-lab-tacacs-mcp/issues/154)). Frontend Dependabot refreshes ([#156](https://github.com/hilather/go-lab-tacacs-mcp/pull/156)–[#160](https://github.com/hilather/go-lab-tacacs-mcp/pull/160): `eslint` 10.14.0, `@vitejs/plugin-react` 6.2.1, `react-router-dom` 7.18.5, `typescript-eslint` 8.72.1, `globals` 17.14.0). This is **not** a RADIUS completeness release. `system.build.get` RADIUS `conformance_status` stays **`partial`**.

## [1.6.3] — 2026-11-02

Dependabot refreshes ([#147](https://github.com/hilather/go-lab-tacacs-mcp/pull/147)–[#152](https://github.com/hilather/go-lab-tacacs-mcp/pull/152): release workflow `docker/login-action` 4.7.0, frontend `eslint` 10.13.0, `@tanstack/react-query` 5.104.5, `vite` 8.3.5, `@testing-library/user-event` 14.6.8, `jsdom` 30.1.3). #152 also raises the Node.js pin from 22.14.0 to 22.23.4 (`.nvmrc`, `web/package.json` engines, Docker `NODE_VERSION`, `Makefile`, `tools/check-hooks.sh`, `tools/generate`, docs), because the undici 8.12.3 that jsdom 30.1.3 pulls in fails on Node 22.14.0. This is **not** a RADIUS completeness release. `system.build.get` RADIUS `conformance_status` stays **`partial`**.

## [1.6.2] — 2026-10-26

Go toolchain 1.26.10 for GO-2026-6809 ([#145](https://github.com/hilather/go-lab-tacacs-mcp/pull/145)) and frontend Dependabot refreshes ([#140](https://github.com/hilather/go-lab-tacacs-mcp/pull/140)–[#144](https://github.com/hilather/go-lab-tacacs-mcp/pull/144): `typescript-eslint` 8.72.0, `zod` 4.6.7, `react-dom` 19.3.1, `@playwright/test` 1.64.1, `vitest` 5.0.5). This is **not** a RADIUS completeness release. `system.build.get` RADIUS `conformance_status` stays **`partial`**.

### Security / toolchain

- Go toolchain **1.26.9** → **1.26.10** (`go.mod` `toolchain`, Actions `go-version`, Docker `GO_VERSION` / smoke image, docs). 1.26.9 lacks the crypto/x509 fix for GO-2026-6809, which govulncheck reports as reachable via `internal/radius/eap/peap/tunnel.go` (`peap.Tunnel.ReadApp` → `tls.Conn.Read` → `x509.Certificate.Verify`).

## [1.6.1] — 2026-10-19

CI and release-workflow hardening (#124–#130), Go toolchain 1.26.9 (#123), frontend security lockfile bumps (#116, #117), and Dependabot refreshes (#118–#122, #131, #133–#138). This is **not** a RADIUS completeness release. `system.build.get` RADIUS `conformance_status` stays **`partial`**.

### Security / toolchain

- CI pins every `uses:` in `.github/workflows/ci.yml` to a full commit SHA with a version comment: `actions/checkout` `3d3c42e5aac5ba805825da76410c181273ba90b1` (v7.0.1), `actions/setup-go` `b7ad1dad31e06c5925ef5d2fc7ad053ef454303e` (v7.0.0), `actions/setup-node` `949feb2413d6458794dcd2491c4babbbce0c15c1` (v7.1.0), `docker/setup-buildx-action` `f87e5991a6d7451dcb8d9637bfbc97413f497069` (v4.4.1), and `actions/upload-artifact` `cf430e030ddbb5b0abf93d22962f4752f3646cd9` (v7.0.2). `pages.yml` pins `actions/checkout` `3d3c42e5aac5ba805825da76410c181273ba90b1` (v7.0.1), `actions/configure-pages` `45bfe0192ca1faeb007ade9deae92b16b8254a0d` (v6.0.0), `actions/upload-pages-artifact` `fc324d3547104276b827a68afc52ff2a11cc49c9` (v5.0.0), and `actions/deploy-pages` `368f82528645a54fb793d4d04e342629a3f51346` (v5.0.1). `make check-tag-ci` enforces `owner/repo@<40 hex>` on every parsed step and job `uses` in every workflow file, including `pages.yml`, through `tools/check-workflows`, and keeps `owner/repo@<40 hex> # vX.Y.Z` as a version-comment line backstop that includes `pages.yml`. In every workflow file, `docker://` steps, local `./` actions, and local `./.github/workflows/...` reusable calls fail that pin rule and are effectively banned. The release workflow sets `GOTOOLCHAIN` to `local`. A branch dispatch (`github.ref` `refs/heads/main`) previously did not share the tag-push group; now dispatch version `vX.Y.Z` or `X.Y.Z` shares `release-<workflow>-refs/tags/vX.Y.Z` with the tag push, and `make check-tag-ci` requires that exact `group` scalar and boolean `cancel-in-progress: false`, and rejects a `concurrency` key on every `release.yml` job the same way `ci.yml` rejects one on every job. `GOTOOLCHAIN: local` on the release workflow is locked by `make check-tag-ci`. `ci.yml` keeps group `ci-${{ github.workflow }}-${{ github.ref }}` and sets cancel-in-progress to `${{ github.ref != 'refs/heads/main' }}`, so main pushes and workflow_dispatch on `refs/heads/main` share that group and let the in-progress run finish, while GitHub keeps one pending run per group and a newer pending run replaces an older pending one, pull requests (`refs/pull/<n>/merge`) and tags keep cancelling superseded runs in their own groups, and `make check-tag-ci` fails closed unless that mapping has those exact scalars and no job sets `concurrency`. `pages.yml` concurrency is locked to group `pages` and boolean `cancel-in-progress: false`, and no `pages.yml` job may set `concurrency`. The whole filename must be lowercase and end in `.yml`, so `pages.yaml`, `pages.YML`, and `Pages.yml` cannot skip the exact-name checks.
- Release workflow checkouts set `persist-credentials: false`, so the job token is not left in `.git/config` for later steps. `make check-tag-ci` fails a `release.yml` `actions/checkout` step unless it sets boolean `false` (a quoted `"false"`, `False`, or a case-variant key set to anything else fails).
- Go toolchain **1.26.8** → **1.26.9** (`go.mod` `toolchain`, Actions `go-version`, Docker `GO_VERSION` / smoke image, docs). 1.26.0–1.26.8 lack the stdlib fixes for GO-2026-6603..6617.
- Release workflow values for the version input and the tag name pass through environment variables and are validated by `tools/release-version.sh` (vX.Y.Z or X.Y.Z with an optional pre-release; no build metadata) before they are used. The workflow token defaults to no permissions. Job grants are notes `contents: read`; wait-ci `contents: read` and `actions: read`; images `contents: read`, `packages: write`, and `id-token: write`; publish `contents: write`. `make check-tag-ci` rejects `${{ }}` in `run` and `shell` values anywhere in `.github/workflows` and any drift in these permissions. The Makefile default `VERSION` from `git describe` is limited to `[A-Za-z0-9._+-]` before recipe expansion, and is `dev` when that result is empty. `make check-tag-ci` also rejects `${{ }}` in step `uses` values, in `actions/github-script` `with.script`, in `docker://` `with.args` and `with.entrypoint`, and, as defence in depth after the pin rule bans them, in local actions reached by `uses: ./` (composite `run` and `shell`, nested actions, and docker action metadata, including scalar `runs.image`). It rejects scalar `permissions: write-all` at workflow or job level in every workflow, including reusable-workflow calls. The derived `VERSION` in `tools/lab-test.sh` uses that same `[A-Za-z0-9._+-]` filter when `TACLAB_VERSION` is unset, and is `dev` when the result is empty.
- Release workflow pins every action to a full commit SHA and grants `packages: write` only on the image job, which is the job that pushes to GHCR. Release notes, the CI wait, and the GitHub Release no longer receive that permission.
- Frontend: `source-map-js` 1.2.1 → 1.2.2 (lockfile only; GHSA-68fv-2mgg-jv7q, high: event-loop denial of service through indexed source-map section offsets). Built UI assets are byte-identical.
- Frontend: `brace-expansion` 1.1.18 → 1.1.21 and 5.0.9 → 5.0.12 (lockfile only, via eslint/minimatch; GHSA-qhr7-859c-m2p7 and GHSA-6j4f-fj2g-mc7p high, GHSA-q2hr-2g5m-vwhr moderate). Built UI assets are byte-identical.
- Frontend: `vite` 8.3.1 → 8.3.4 ([#121](https://github.com/hilather/go-lab-tacacs-mcp/pull/121), [#136](https://github.com/hilather/go-lab-tacacs-mcp/pull/136)); `jsdom` 30.1.1 → 30.1.2 ([#122](https://github.com/hilather/go-lab-tacacs-mcp/pull/122)); `vitest` 5.0.0 → 5.0.3 ([#120](https://github.com/hilather/go-lab-tacacs-mcp/pull/120)); `@tanstack/react-query` 5.104.0 → 5.104.2 ([#119](https://github.com/hilather/go-lab-tacacs-mcp/pull/119), [#134](https://github.com/hilather/go-lab-tacacs-mcp/pull/134)); `globals` 17.12.0 → 17.13.0 ([#118](https://github.com/hilather/go-lab-tacacs-mcp/pull/118)); `eslint` 10.11.0 → 10.12.0 ([#137](https://github.com/hilather/go-lab-tacacs-mcp/pull/137)); `@vitejs/plugin-react` 6.1.1 → 6.1.2 ([#138](https://github.com/hilather/go-lab-tacacs-mcp/pull/138)); `zod` 4.6.5 → 4.6.6 ([#135](https://github.com/hilather/go-lab-tacacs-mcp/pull/135)); `@playwright/test` 1.63.0 → 1.64.0 ([#133](https://github.com/hilather/go-lab-tacacs-mcp/pull/133)).
- Bump `golang.org/x/crypto` 0.57.0 → 0.58.0, which moves `golang.org/x/text` 0.42.0 → 0.43.0, `golang.org/x/sys` 0.48.0 → 0.49.0 and `golang.org/x/sync` 0.23.0 → 0.24.0 ([#131](https://github.com/hilather/go-lab-tacacs-mcp/pull/131)).

## [1.6.0] — 2026-10-04

Security and contract fixes from the review series (#103–#114) plus frontend Dependabot refreshes (#98–#102). v1.5.2 is a catch-up tag at `1a94f18` (its section below is unchanged), so this section lists everything merged after that commit. Several fixes change behavior an operator or client can see; see **Changed**. This is **not** a RADIUS completeness release. `system.build.get` RADIUS `conformance_status` stays **`partial`**.

### Security

- TLS: RadSec passes the authenticated peer certificate fingerprint into challenge processing, so certificate-bound challenges work. CRL checks fail closed unless a current CRL is signed by the verified certificate issuer; before this, serial numbers were trusted without checking the issuer, signature or validity. TACACS also rejects CRLs whose `ThisUpdate` is in the future. Authenticating a configured CRL costs about 249 µs per handshake, not per RADIUS packet ([#103](https://github.com/hilather/go-lab-tacacs-mcp/pull/103)).
- Browser sessions are bound to a token incarnation. Revoking and recreating a token ID, replacing its credential or grants, or restoring an override invalidates existing cookies, so an old cookie can no longer come back to life or pick up the replacement token's permissions. Unrelated state changes keep sessions, and forgetting a token reclaims its sessions ([#104](https://github.com/hilather/go-lab-tacacs-mcp/pull/104)).
- REST/MCP event streams re-check the authenticated token incarnation and session, so a stream no longer keeps its original authorization forever. At most 128 REST/MCP streams are admitted at once (ADR 0031) ([#111](https://github.com/hilather/go-lab-tacacs-mcp/pull/111)).
- RADIUS CoA/Disconnect follow RFC 5176: requests carry a Message-Authenticator computed with zeroed authenticator fields, then the MD5 Request Authenticator. Inbound packets are checked for both before any side effect. Outbound exchanges ignore replies from the wrong sender, with the wrong Identifier, or from the wrong ACK/NAK family, wait until the original deadline, and stop promptly on cancellation (ADR 0024) ([#113](https://github.com/hilather/go-lab-tacacs-mcp/pull/113)).

### Added

- Administrative create/reset/reload retries now share bounded in-memory idempotency replay across REST and MCP, preserving original revisions. Unsupported keys, including one-time token creation, fail before mutation; replay entries expire after ten minutes ([#114](https://github.com/hilather/go-lab-tacacs-mcp/pull/114), ADR 0033).
- REST `Idempotency-Key` values are no longer trimmed by the adapter; keys are compared byte-for-byte after standard HTTP whitespace parsing, so values differing only in Unicode whitespace (for example U+00A0) or other bytes are distinct keys ([#114](https://github.com/hilather/go-lab-tacacs-mcp/pull/114)).
- MCP tool and resource dispatch uses the authenticated snapshot to prevent token replacement during request decoding from crossing credential incarnations ([#114](https://github.com/hilather/go-lab-tacacs-mcp/pull/114)).

### Changed

- Reject unsupported native admin HTTP TLS instead of silently serving plaintext; hosted HTTPS uses a reverse proxy with explicitly secure browser cookies (ADR 0032). Configurations with `listeners.http.tls.enabled: true` now fail validation (including reload) and startup; set it to `false`, terminate HTTPS at a reverse proxy, and set `api.ui_session.cookie_secure: true` ([#112](https://github.com/hilather/go-lab-tacacs-mcp/pull/112)).
- Cancel REST/MCP streams and mark unready before shutdown drains; force-close stalled HTTP connections after the grace and report HTTP/observability shutdown failures. Protocol grace cancellation retains its established behavior ([#112](https://github.com/hilather/go-lab-tacacs-mcp/pull/112)).
- Configuration fingerprints cover all normalized non-secret content (policy matches and replies, memberships, grants, limits); runtime credential changes contribute through a process-keyed aggregate. Fingerprints stay opaque, and their values differ from earlier releases. Every successful publication, including reset and SIGHUP reload, emits exactly one ordered `state.revision.changed` event, so connected clients refresh after external changes ([#107](https://github.com/hilather/go-lab-tacacs-mcp/pull/107)).
- Release CI: the release workflow now requires the CI run for the exact tag push (tag name, `push` event and SHA) and watches it to completion. A green `main` or pull-request run for the same commit no longer satisfies the gate. Tag names are passed as quoted environment values. `make check-tag-ci` runs in `make ci` and GitHub CI ([#108](https://github.com/hilather/go-lab-tacacs-mcp/pull/108)).
- RADIUS lab fixtures signed with the old CoA/Disconnect nonce must be regenerated. Legacy internal nonce inputs still compile but are ignored when encoding ([#113](https://github.com/hilather/go-lab-tacacs-mcp/pull/113)).

### Fixed

- TACACS+: a second live session on a connection is rejected unless the first request/reply negotiated single-connect, so an interactive login can no longer be multiplexed without negotiation. The shutdown race on sequence state is gone, and a stopped session no longer dispatches queued packets or sends a handler result ([#105](https://github.com/hilather/go-lab-tacacs-mcp/pull/105)).
- PEAP: input, output and reassembly flights are capped at 64 KiB, and tunnel capacity is reserved from the Challenge limits (four 64 KiB buffers per tunnel, so the default 1 MiB admits four concurrent tunnels; ADR 0030). Tunnels close on terminal responses, idle expiry, runtime reset and shutdown. Malformed declared lengths, repeated length flags, unsupported versions and wrong continuation identifiers fail closed ([#106](https://github.com/hilather/go-lab-tacacs-mcp/pull/106)).
- State: normalized Unicode user IDs no longer publish and then return an error; token mutations write audit records; deleted or replaced runtime verifiers are released; reset-style candidate validation ignores the overlay that reload would discard ([#107](https://github.com/hilather/go-lab-tacacs-mcp/pull/107)).
- UI: session restore no longer requires `state:read` (it uses the canonical session response); a stale-write retry keeps the original delete/revoke intent instead of turning into another operation; live event views keep and reconcile the latest 1,000 events, including batched resets and cancelled updates; accounting and state events refresh the affected RADIUS views ([#109](https://github.com/hilather/go-lab-tacacs-mcp/pull/109)).
- Bind RADIUS credentials and policy to the admitted snapshot, preserve separate UDP/RadSec endpoint policies, and release compiled TACACS policy engines with their snapshots ([#110](https://github.com/hilather/go-lab-tacacs-mcp/pull/110)).
- RadSec loads the published snapshot for each packet on an open connection. Disabled users, password changes, and policy or endpoint edits apply to the next packet; a client that is deleted or no longer matches its certificate closes the connection. The shared secret and TLS identity stay bound at handshake until reconnect ([#110](https://github.com/hilather/go-lab-tacacs-mcp/pull/110)).
- PEAP now matches EAP policy and preserves supported reply profiles in its final Access-Accept ([#110](https://github.com/hilather/go-lab-tacacs-mcp/pull/110)).
- Concurrent accounting retries with changed identifiers or delay times produce one event while retaining independently signed replies; failed sink calls remain retryable. RADIUS conformance stays partial ([#110](https://github.com/hilather/go-lab-tacacs-mcp/pull/110)).
- Events: concurrent acceptance delivers IDs in order, each consumer gets its own copy of the payload so retained history cannot be changed, and REST reconnect replays the whole bounded window instead of stopping after 200 entries ([#111](https://github.com/hilather/go-lab-tacacs-mcp/pull/111)).

### Security / toolchain

- Frontend: `jsdom` 30.1.0 → 30.1.1 ([#98](https://github.com/hilather/go-lab-tacacs-mcp/pull/98)); `vite` 8.3.0 → 8.3.1 ([#99](https://github.com/hilather/go-lab-tacacs-mcp/pull/99)); `react-router-dom` 7.18.3 → 7.18.4 ([#100](https://github.com/hilather/go-lab-tacacs-mcp/pull/100)); `@tanstack/react-query` 5.102.8 → 5.104.0 ([#101](https://github.com/hilather/go-lab-tacacs-mcp/pull/101)); `typescript-eslint` 8.70.0 → 8.70.1 ([#102](https://github.com/hilather/go-lab-tacacs-mcp/pull/102)).

## [1.5.2] — 2026-09-21

Post-1.5.1 Dependabot refreshes: x/crypto, MCP go-sdk, and frontend lint/build toolchain (including tip deps #92–#96 after #91). This is **not** a RADIUS completeness release. `system.build.get` RADIUS `conformance_status` stays **`partial`**.

### Security / toolchain

- Bump `golang.org/x/crypto` 0.56.0 → 0.57.0 ([#83](https://github.com/hilather/go-lab-tacacs-mcp/pull/83)).
- Bump `github.com/modelcontextprotocol/go-sdk` 1.7.0 → **1.8.0** ([#85](https://github.com/hilather/go-lab-tacacs-mcp/pull/85)).
- Frontend: `typescript-eslint` 8.69.0 → 8.70.0 ([#86](https://github.com/hilather/go-lab-tacacs-mcp/pull/86)); `eslint` 10.9.1 → 10.10.0 ([#87](https://github.com/hilather/go-lab-tacacs-mcp/pull/87)); `globals` 17.11.0 → 17.12.0 ([#88](https://github.com/hilather/go-lab-tacacs-mcp/pull/88)); `zod` 4.5.4 → 4.6.5 ([#89](https://github.com/hilather/go-lab-tacacs-mcp/pull/89)); `vite` 8.2.2 → 8.3.0 ([#90](https://github.com/hilather/go-lab-tacacs-mcp/pull/90)).
- Frontend (post-#91 tip): `react-dom` 19.2.8 → 19.3.0 and `@types/react-dom` 19.2.5 → 19.3.0 ([#96](https://github.com/hilather/go-lab-tacacs-mcp/pull/96)); `eslint` 10.10.0 → 10.11.0 ([#95](https://github.com/hilather/go-lab-tacacs-mcp/pull/95)); `jsdom` 30.0.1 → 30.1.0 ([#94](https://github.com/hilather/go-lab-tacacs-mcp/pull/94)); `eslint-plugin-react-refresh` 0.5.5 → 0.5.7 ([#93](https://github.com/hilather/go-lab-tacacs-mcp/pull/93)); `@playwright/test` 1.62.1 → 1.63.0 ([#92](https://github.com/hilather/go-lab-tacacs-mcp/pull/92)).

## [1.5.1] — 2026-09-14

Post-1.5.0 Go/x/crypto bump, frontend Dependabot refreshes, and leftover docs pin alignment. This is **not** a RADIUS completeness release. `system.build.get` RADIUS `conformance_status` stays **`partial`**.

### Security / toolchain

- Coordinated Go **1.26.8** toolchain bump with `golang.org/x/crypto` **v0.56.0** ([#75](https://github.com/hilather/go-lab-tacacs-mcp/pull/75)): `go 1.26.0` + `toolchain go1.26.8`, Actions/Docker pins, and generated toolchain record. Leftover AGENTS / QUICKSTART / INTEROP pins aligned to the same toolchain ([#81](https://github.com/hilather/go-lab-tacacs-mcp/pull/81)).
- Frontend: `react-router-dom` 7.18.2 → 7.18.3 ([#70](https://github.com/hilather/go-lab-tacacs-mcp/pull/70)), `@tanstack/react-query` 5.102.5 → 5.102.8 ([#73](https://github.com/hilather/go-lab-tacacs-mcp/pull/73)), `zod` 4.4.3 → 4.5.4 ([#76](https://github.com/hilather/go-lab-tacacs-mcp/pull/76)), `@vitejs/plugin-react` 6.1.0 → 6.1.1 ([#74](https://github.com/hilather/go-lab-tacacs-mcp/pull/74)).
- Frontend: importable `typescript` 5.9.3 → **6.0.3** ([#72](https://github.com/hilather/go-lab-tacacs-mcp/pull/72)); `typescript-eslint` 8.68.0 → 8.69.0 ([#78](https://github.com/hilather/go-lab-tacacs-mcp/pull/78)); `vitest` 4.1.11 → **5.0.0** ([#77](https://github.com/hilather/go-lab-tacacs-mcp/pull/77)). Typecheck/build still run TypeScript **7.0.2** via the `typescript7` alias (`npm:typescript@7.0.2`).
- Frontend: `@testing-library/react` 16.3.0 → 16.3.3 ([#79](https://github.com/hilather/go-lab-tacacs-mcp/pull/79)); `@testing-library/user-event` 14.6.1 → 14.6.7 ([#71](https://github.com/hilather/go-lab-tacacs-mcp/pull/71), [#80](https://github.com/hilather/go-lab-tacacs-mcp/pull/80)).

## [1.5.0] — 2026-08-29

Dark operator chrome and session-scope rehydrate, plus post-1.4.0 frontend and Actions toolchain bumps. This is **not** a RADIUS completeness release. `system.build.get` RADIUS `conformance_status` stays **`partial`**.

### UI

- Operator SPA uses dark chrome (`#0b0c0e` / `#121317` / `#181a1f`, IBM Plex self-hosted). Grouped rail: Lab, Directory, TACACS+, RADIUS. Events is a live AAA log (protocol + Auth/Acct/Fail chips; WHEN/WHO/WHAT/WHERE/PROTO/RESULT). Status has one Lab posture strip and last-N events. Remaining page bodies use the same muted lede, quiet empty states, and panel form chrome. Confirm dialogs put Cancel first and name the object id; DAC copy kicks a NAS, overlay reset does not.
- Cookie restore no longer invents a `state:read`-only principal. A hard reload or new tab of `/tokens` (and other scoped pages) rehydrates scopes from `GET /api/v1/session` when `sessionStorage` has no principal cache. Sign-out still clears the session.

### Security / toolchain

- Frontend: ESLint 9.39.5 → 10.9.1 and `@eslint/js` 9.39.5 → 10.0.1. `eslint-plugin-jsx-a11y` stays 6.10.2 (no ESLint 10 peer yet); `npm ci` uses an override so that plugin takes the repo ESLint 10. `typescript-eslint` 8.67.0 → 8.68.0.
- Frontend typecheck/build run TypeScript **7.0.2** via the `typescript7` alias (`npm:typescript@7.0.2`). The importable `typescript` package stays **5.9.3** so `typescript-eslint` can `require("typescript")` (TS 7.0 has no Compiler API; peer is `<6.1.0`). `node_modules/.bin/tsc` remains 5.9. Isolated Dependabot `typescript` 5.9 → 7 PRs stay blocked until 7.1.
- Frontend: `eslint-plugin-react-refresh` 0.4.26 → 0.5.5, `@tanstack/react-query` 5.101.4 → 5.102.5, `@types/react-dom` 19.2.4 → 19.2.5, `vite` 8.2.1 → 8.2.2, `@vitejs/plugin-react` 6.0.5 → 6.1.0, `vitest` 4.1.10 → 4.1.11.
- GitHub Actions: `docker/build-push-action` 6 → 7.

## [1.4.0] — 2026-08-23

Caller-supplied lab secrets for `labgen`, plus post-1.3.0 dependency bumps. This is **not** a RADIUS completeness release. `system.build.get` RADIUS `conformance_status` stays **`partial`**.

### Lab

- `labgen -secrets-from <yaml>` accepts a caller-supplied API token, TACACS and RADIUS shared secrets, and the five plaintext lab passwords. PKI and Argon2id verifiers are still generated. Shared secrets fail closed on the same lab policy as generated YAML (length, character classes, known-weak values, TACACS ≠ RADIUS). Default `labgen` with no flag is unchanged (random secrets).

### Security / toolchain

- Bump `golang.org/x/crypto` 0.54.0 → 0.55.0.
- GitHub Actions: `actions/upload-pages-artifact` 3 → 5, `actions/deploy-pages` 4 → 5, `actions/download-artifact` 4 → 8, `docker/login-action` 3 → 4, `actions/configure-pages` 5 → 6.
- Frontend: `eslint-plugin-react-hooks` 5.2.0 → 7.1.1, `globals` 16.5.0 → 17.11.0.

## [1.3.0] — 2026-08-17

In-memory RADIUS remaining-work program ([ADRs 0020](https://github.com/hilather/go-lab-tacacs-mcp/blob/v1.3.0/docs/decisions/0020-in-memory-radius-remaining-work-program.md)–[0029](https://github.com/hilather/go-lab-tacacs-mcp/blob/v1.3.0/docs/decisions/0029-user-group-radius-policy-attachment.md)) plus opt-in PEAP Start / PEAPv0 EAP-MSCHAPv2 ([ADR 0030](https://github.com/hilather/go-lab-tacacs-mcp/blob/v1.3.0/docs/decisions/0030-radius-peap-tls-in-eap-start.md)). This is **not** a RADIUS completeness release. `system.build.get` RADIUS `conformance_status` stays **`partial`**.

### Residual limits (prominent)

- Overlay, Challenge store, CoA session index, retransmission cache, accounting journal, and the event ring stay **memory-only**. There is **no persistent accounting**. Restart / `runtime.reset` restore the YAML baseline.
- PEAP is opt-in `peap` only ([ADR 0030](https://github.com/hilather/go-lab-tacacs-mcp/blob/v1.3.0/docs/decisions/0030-radius-peap-tls-in-eap-start.md)): Identity issues PEAP Start, then a TLS 1.3 tunnel carries inner PEAPv0 EAP-MSCHAPv2. Not PEAPv1/GTC, PEAP-EAP-TLS, crypto-binding, or Windows interop. Type 25 without `peap` still fail-closes. No EAP-TLS / EAP-TTLS / TEAP / pass-through. `taclabd` reuses the default RadSec TLS identity, then the SecureTACACS default; it does **not** mint ephemeral PEAP certs. Opt-in `peap` without a configured identity fail-closes.
- No DTLS, no RADIUS/1.1, no cleartext RADIUS/TCP, no RADIUS proxy / realm routing.
- `system.build.get` RADIUS `conformance_status` stays `partial`. Named `Cisco-AVPair`, RadSec, and DAC CoA do not make TacLab complete RADIUS. There is no complete-RADIUS badge.
- RadSec is an optional TLS 1.3 stream on TCP 2083, default off — not “UDP plus TLS.” Shared secret is still required on RADIUS/TLS endpoints. The informal well-known value `radsec` is not a default.
- DAC CoA always uses the client’s **UDP** RADIUS endpoint secret. A TLS-only RADIUS client cannot originate CoA. Inbound :3799 is an RFC 5176 echo fixture and does **not** kick a NAS.
- Empty `allowed_authentication_methods` still compiles to `[pap, chap]`; `eap` / `peap` / `mschapv1` / `mschapv2` are opt-in.

### Protocol

- Bounded in-memory RADIUS Challenge State store: UDP source-IP and TLS cert binds, TTL, consume-on-use, capacity fail-closed. Continuation failures use `reject_invalid_state` / `reject_challenge_expired` / `reject_challenge_binding` / `reject_challenge_capacity`. Restart / `runtime.reset` wipe the store ([ADR 0021](https://github.com/hilather/go-lab-tacacs-mcp/blob/v1.3.0/docs/decisions/0021-radius-access-challenge-state-gate.md)).
- RADIUS terminates EAP Identity (type 1) and EAP-MD5 (type 4) when a client opts in with `allowed_authentication_methods: […, eap]`. Other EAP types get generic EAP-Failure + Access-Reject (`reject_unsupported_eap_method`); oversize concatenated EAP-Message is `reject_eap_too_long`. First live Access-Challenge provider. `R65-ACCESS-004` is `PASS` with independent `internal/radius/testclient` wire evidence. `must_change_login` after a good MD5 is Access-Reject + the same generic EAP-Failure as a bad password ([ADR 0022](https://github.com/hilather/go-lab-tacacs-mcp/blob/v1.3.0/docs/decisions/0022-radius-eap-identity-md5.md)).
- Opt-in `peap` issues EAP-Request/PEAP Start (type 25, RFC 5216 S flag, PEAPv0) after Identity, then a consume-on-use TLS-in-EAP pump completes a server-authenticated TLS 1.3 tunnel and an inner EAP-MSCHAPv2 conversation via the same AAA path as RADIUS MS-CHAP ([ADR 0030](https://github.com/hilather/go-lab-tacacs-mcp/blob/v1.3.0/docs/decisions/0030-radius-peap-tls-in-eap-start.md)). `taclabd` attaches PEAP from the default RadSec or SecureTACACS TLS identity (no ephemeral mint). Independent `testclient` UDP evidence covers Start, ClientHello→server TLS records, and Accept. `PRJ-EAP-003` stays `DEFERRED_MAY`.
- RADIUS Access-Request accepts opt-in Microsoft MS-CHAPv1/v2 VSAs (RFC 2548 vendor 311) with independent RADIUS wire vectors. Must-change after a good MS-CHAP verify is Access-Reject `reject_password_change_required` with no `MS-CHAP-Error`. MS-CHAPv2 Accept includes `MS-CHAP2-Success`. TACACS START fixtures are not RADIUS evidence ([ADR 0023](https://github.com/hilather/go-lab-tacacs-mcp/blob/v1.3.0/docs/decisions/0023-radius-mschap-vsas.md)).
- RADIUS access evaluation order is user policy, then each `effectiveGroups` policy (same membership/order as TACACS), then client `access_policy_id`, then optional `fallback_radius_policy_id`, then default deny ([ADR 0029](https://github.com/hilather/go-lab-tacacs-mcp/blob/v1.3.0/docs/decisions/0029-user-group-radius-policy-attachment.md)). First matching rule wins.
- Fail-closed operator RADIUS dictionaries (schema v2 `radius_dictionaries`). TacLab YAML only; local absolute files; size-capped. Cannot redefine built-in IETF attributes, cannot downgrade secret sensitivity, and cannot claim reserved vendor IDs `0` / `9` / `311` or names `Cisco-AVPair` / `MS-CHAP-*`. Remote files and FreeRADIUS `$INCLUDE` are rejected. `DictionaryVersion` stays exactly `builtin-mvp-1` when no operator file is compiled ([ADR 0026](https://github.com/hilather/go-lab-tacacs-mcp/blob/v1.3.0/docs/decisions/0026-radius-operator-dictionaries.md)).
- Named RADIUS `Cisco-AVPair` (vendor 9, vendor-type 1) decode/encode. Reply profiles accept `name: Cisco-AVPair` / `value: shell:priv-lvl=15` and the existing raw `{vendor: 9, code: 1, value_hex}` form; both produce the same wire. Unknown Cisco vendor-types stay raw. Evidence is independent `internal/radius/testclient` fixtures. `PRJ-CISCO-001` is PASS. Optional `make cisco-lab` RADIUS IOL snippet SKIP without `TACLAB_IOL_IMAGE`; a skip is not Cisco PASS and not RADIUS PASS ([ADR 0027](https://github.com/hilather/go-lab-tacacs-mcp/blob/v1.3.0/docs/decisions/0027-named-cisco-avpair-independent-fixtures.md)).
- Optional RADIUS/TLS 1.3 (RadSec) listener: length-prefixed RADIUS packets (RFC 6613 §2.6) inside TLS 1.3 mTLS on TCP 2083 ([ADR 0025](https://github.com/hilather/go-lab-tacacs-mcp/blob/v1.3.0/docs/decisions/0025-radius-radsec-tls13-first-slice.md)). Default `listeners.radius.radsec.enabled: false`. A client may have one RADIUS UDP endpoint and one RADIUS TLS endpoint. `certificate_only` is legal when a TACACS TLS **or** RADIUS TLS endpoint exists. `system.build.get` RADIUS standards add `RFC 6614`. `PRJ-RADSEC-001` PASS; `PRJ-RADSEC-002` (DTLS/1.1) `DEFERRED_MAY`.

### RADIUS CoA / Disconnect

- In-memory accounting session index fed by Start/Interim/Stop; Accounting-On/Off flush matching rows. Access-Accept never inserts. Wiped on `runtime.reset`.
- Originate CoA-Request / Disconnect-Request (RFC 5176 codes 40–45) from REST/MCP. Message-Authenticator required. Handle path needs Accounting-Start; explicit `client_id` + destination covers access-only labs.
- Both paths use the client's **UDP** RADIUS endpoint secret, `coa_destination`, and `nas_coa_port`. `SessionRecord.EndpointID` is not the secret key. No UDP endpoint → `RADIUS_SECRET_MISSING` ([ADR 0024](https://github.com/hilather/go-lab-tacacs-mcp/blob/v1.3.0/docs/decisions/0024-radius-coa-disconnect.md)).
- New scope `radius:dynamic` in the closed set. Example `lab-admin` does **not** receive it. `sessions.list` is `state:read`; raw `acct_session_id` needs `events:sensitive`. `expected_revision` is rejected on originate (not overlay CAS).
- Optional inbound DAS listener (`listeners.radius.dynamic_authorization`, UDP 3799, default off) is an RFC 5176 echo fixture. It mutates the in-memory session index only and never forwards to a NAS. Unknown client / missing or invalid Message-Authenticator are silent discards. Session miss is NAK Error-Cause 503. `radius:dynamic` is not required on the packet path.

### Admin surfaces

- `radius.access.test` / `taclab.radius.access.test` `method.type` grows `eap`, `mschapv1`, and `mschapv2` (`PARITY_REQUIRED`). EAP Identity (no challenge/response) returns `outcome=access_challenge` with `state_present: true` only — never raw State and never EAP-Message. One-shot EAP-MD5 uses write-only challenge/response (wiped). MS-CHAP material is wiped and omitted from replies. `radius.policy.evaluate` accepts the same method tokens.
- `users.create` / `users.update` / `groups.create` / `groups.update` accept optional `radius_policy_id` (omitted keeps; JSON `null` clears). List/get/export include the field on v2 views. REST and MCP share the same types.
- `radius.attributes.list` includes `source` (`builtin` or `operator:<id>`). Metadata only; no values. `system.status.get` reports `dictionary_version`.
- UI RADIUS Sessions (`/radius-sessions`) lists the in-memory accounting index (`state:read`). CoA/Disconnect DAC buttons require `radius:dynamic` and never treat inbound :3799 as a device kick. User/group editors expose `radius_policy_id`. RADIUS Auth Test offers Challenge/EAP/MS-CHAP methods. Attribute list shows dictionary `source`.

### Configuration

- v2 `listeners.radius.access` gains `challenge_ttl` (default `30s`, 5s–60s), `challenge_entries` (default `4096`, 16–65536), and `challenge_bytes` (default `1MiB`, 64KiB–8MiB). Accounting rejects those keys.
- Schema v2 accepts optional `users[].radius_policy_id` and `groups[].radius_policy_id`. Unknown policy ids fail compile (`CONFIG_YAML_INVALID`). Schema v1 still rejects those keys.
- Schema v2 additive `listeners.radius.radsec` (bind `0.0.0.0:2083`, `transport: tls`) and client `transport: tls` on `protocol: radius`. v1 documents reject those keys.

### Lab

- Optional Compose overlays `compose.dynauth.yaml` (UDP 3799) and `compose.radsec.yaml` (TCP 2083) publish ports only. Listeners stay **default off**. Combined TACACS+RADIUS and RADIUS-only labs still pass.
- `labtest` adds `LAB-RADIUS-DYNAUTH` and `LAB-RADIUS-RADSEC`. Both **SKIP** when the listener is absent or disabled and do not require new listeners to be on. Combined/RADIUS-only reports stay green.

### Performance

- Recorded Challenge / EAP Identity / MS-CHAP / session-index / Cisco-AVPair benches in [`benchmarks/budgets.yaml`](https://github.com/hilather/go-lab-tacacs-mcp/blob/v1.3.0/benchmarks/budgets.yaml). No RadSec microbench exists yet — do not invent numbers.

### Documentation

- Operator residual table and PEAP/RadSec/CoA honesty: [docs/OPERATOR.md](https://github.com/hilather/go-lab-tacacs-mcp/blob/v1.3.0/docs/OPERATOR.md) §1.1, [docs/RADIUS_CONFORMANCE.md](https://github.com/hilather/go-lab-tacacs-mcp/blob/v1.3.0/docs/RADIUS_CONFORMANCE.md). QA recipes in OPERATOR §14 still cover must-change, method allow-lists, and RADIUS access test. `radius.access.test` `method.type` does not grow `peap`.
- Binding ADRs: [0020](https://github.com/hilather/go-lab-tacacs-mcp/blob/v1.3.0/docs/decisions/0020-in-memory-radius-remaining-work-program.md)–[0030](https://github.com/hilather/go-lab-tacacs-mcp/blob/v1.3.0/docs/decisions/0030-radius-peap-tls-in-eap-start.md).

### Security / toolchain

- Bump `golang.org/x/crypto` 0.31.0 → 0.54.0 and `golang.org/x/text` 0.40.0 → 0.41.0.
- GitHub Actions: `actions/checkout` 5 → 7, `actions/setup-go` 5 → 7, `actions/setup-node` 5 → 7, `actions/upload-artifact` 4 → 7, `docker/setup-buildx-action` 3 → 4.
- Frontend: Vite 8 with `@vitejs/plugin-react` 6 (Vite 7 cannot resolve that peer), Vitest 4.1, zod 4.4, jsdom 30.

## [1.2.0] — 2026-08-16

User-lifecycle must-change lock and MCP client compatibility. This is **not** a RADIUS completeness release. `system.build.get` RADIUS `conformance_status` stays `partial`.

### Residual limits (prominent)

- In-LOGIN / in-ENABLE extra GETPASS is a **TacLab/vendor extension**, not RFC 8907 LOGIN (§5.4.2.1) or ENABLE (§5.4.2.6). RFC change-password remains **CHPASS**.
- RADIUS still has no Access-Challenge, Microsoft Password-Expired VSA, or named `Cisco-AVPair`. Must-change on RADIUS is Access-Reject `reject_password_change_required` only.
- Published PHCs and MCP/REST-set flags are overlay-only. YAML-set flags return on `runtime.reset` / restart; the YAML baseline is never rewritten.
- MCP owns fixture + assert + admin rotate. It cannot send TACACS CONTINUE or complete GETPASS. Hosted agents finish a change with `users.update` secret rotate.
- No `taclab.qa.*` tools.

### Protocol

- Fail-closed login-class lock (`must_change_login`): after a successful verify, ASCII LOGIN **may** continue with extra GETPASS new/confirm when the client allows `ascii_chpass` (or `allowed_methods` is empty); otherwise FAIL with `server_msg=Password change required` and no overlay mutation. PAP / CHAP / MS-CHAP FAIL with the same `server_msg`. The lock is identity-level — CHAP / MS-CHAP fail even though they verify challenge material. `must_change_login` does not apply to ENABLE. Combined account-expiry / disabled / restricted / unknown / wrong-password stay uniform FAIL (empty `server_msg`).
- In-ENABLE GETPASS new/confirm after a successful ENABLE verify when `must_change_enable` is set. Overlay-only PHC via `OverrideEnableVerifier`.
- RADIUS Access-Reject `reject_password_change_required` after a good PAP/CHAP verify while `must_change_login` is set (no extra attributes).

### Admin surfaces

- `users.create` / `users.update` / `users.get` / `users.list` and `config.export` expose top-level `must_change_login` / `must_change_enable` (default `false`). REST and MCP (`taclab.users.*`) share the same types. `authentication.test` `status` includes `must_change` (not a TACACS or RADIUS packet status). `radius.access.test` `reason_code` includes `reject_password_change_required`. Unknown JSON on user mutations is rejected.
- Users page shows `Must change login` / `Must change enable` badges and editor checkboxes. Authentication test displays status `must_change` with warn styling.
- `api.mcp.allow_legacy_clients` (default `false`): opt-in relaxation of the HTTP-level `MCP-Protocol-Version: 2026-07-28` pin. When enabled, requests with a missing or older header pass through to the official SDK transport, which negotiates the protocol version during `initialize` — this lets older-generation MCP clients (gateways/proxies such as MCPJungle) connect. `subscriptions/listen` still requires the pinned version.

### Documentation

- [ADR 0019](https://github.com/hilather/go-lab-tacacs-mcp/blob/v1.2.0/docs/decisions/0019-force-password-change.md) — login-class lock and vendor-extension GETPASS contract.
- [docs/OPERATOR.md](https://github.com/hilather/go-lab-tacacs-mcp/blob/v1.2.0/docs/OPERATOR.md) §14 copy-paste MCP recipes for must-change fixture, assert, rotate, disable, account window, groups, client restriction, tombstone/reveal, `allowed_methods`, `policy.evaluate`, and `runtime.reset`. Overlay vs YAML (K16) is documented on every must-change recipe. No compose fixture user.

## [1.1.0] — 2026-08-15

RADIUS/UDP **lab profile** in the existing `taclabd` process. This is **not** a RADIUS completeness release. Product, module, binary, and image names are unchanged ([ADR 0018](https://github.com/hilather/go-lab-tacacs-mcp/blob/main/docs/decisions/0018-preserve-product-and-module-names-for-first-radius-release.md)).

### Residual limits (prominent)

- Single-replica **lab appliance**. Overlay, RADIUS cache, accounting journal, and event ring are memory-only and vanish on restart or `runtime.reset`.
- RADIUS is **UDP on a controlled lab network only**. MD5/HMAC-MD5, spoofable datagrams, mostly cleartext attributes. Keep 1812/1813 off the public internet. No RadSec, DTLS, RADIUS/TCP, or RADIUS/1.1.
- Deferred: Access-Challenge, EAP method termination, CoA/Disconnect, RADIUS MS-CHAP, named `Cisco-AVPair` (waits on independent IOL vectors), custom dictionary files, user/group RADIUS rules, persistent accounting, proxying.
- `system.build.get` RADIUS `conformance_status` stays `partial`. External `radclient` / Cisco IOL skip is **not** RADIUS PASS. Do **not** advertise complete RADIUS.

### Configuration

- Baseline loader accepts `schema_version: 1` and `schema_version: 2`. v1 files migrate **in memory** to named listener structs; source files are never rewritten. Mixed v1/v2 listener keys fail closed.
- v2 uses `listeners.tacacs.legacy` / `tacacs.tls` / `radius.access` / `radius.accounting` / `http`. RADIUS listeners default `enabled: false` (`max_packet_bytes` default **4096**). `server.admin_only` and `security.radius_shared_secrets` are v2-only.
- v2 clients accept `endpoints[]` with a distinct `radius_shared_secret` purpose and role-specific RADIUS LPM indexes. Flatten TACACS fields are a projection of TACACS endpoints.
- v2 accepts `radius_policies` / `radius_reply_profiles` / `fallback_radius_policy_id` (client + optional fallback, default deny). User/group RADIUS fields remain unknown.
- `config.export` **never** emits v2 YAML for a v1 source without the explicit convert flag `normalize=true` (default false). A v2 source exports as v2.
- Invalid RADIUS compile leaves the previous snapshot. Overlay client patches retain omitted RADIUS secrets.

### Protocol

- In-tree RADIUS codec, IETF MVP dictionary (`builtin-mvp-1`), authenticators, User-Password hide/unhide, and Message-Authenticator. One datagram, 20..4096 octets. Named `Cisco-AVPair` is not added.
- Access-Request PAP and CHAP → compiled policy → Access-Accept or Access-Reject. Message-Authenticator first, then unmodified Proxy-State. No Access-Challenge.
- Accounting Start, Stop, Interim-Update, Accounting-On, Accounting-Off into the memory ring. Accounting-Response only after the ring accepts the record. Exact-response cache plus a semantic journal that excludes Acct-Delay-Time. Ambiguous identity is fail-open-to-ack and sample-capped.
- Message-Authenticator required on Access-Request by default; always inserted on Access and Accounting responses; validate-if-present on inbound Accounting-Request. Weaker Access mode is per-endpoint, warned, and badged.

### Runtime

- `taclabd serve` registers enabled RADIUS/UDP access and accounting listeners on `internal/runtime.Registry` (bounded receive, worker pool, per-source rate, retransmission cache). Unknown or ambiguous sources are silently discarded.
- Readiness is snapshot + every required listener + at least one AAA listener (TACACS or RADIUS), unless `server.admin_only: true`. RADIUS-only labs are legal. Default example YAML stays `enabled: false`.

### Admin surfaces

- `system.status.get` / `system.build.get` / `events.list` are protocol-aware. RADIUS `conformance_status` is `partial`.
- Client CRUD exposes canonical `endpoints` plus a flattened `protocols.radius` view.
- RADIUS diagnostics (`radius.access.test`, `radius.policy.evaluate`, `radius.attributes.list`) with REST/MCP parity. Access test uses the same `AuthenticateAccess` path as UDP and wipes passwords.
- UI status, clients, RADIUS test/explain, and event filters are protocol-aware. Insecure-compatibility badge when Message-Authenticator is not required.

### Lab

- Compose maps RADIUS/UDP host ports 1812/1813 and a distinct `lab_switches_radius_secret`. `labgen` writes combined and RADIUS-only schema v2 profiles (`configs/lab.example.v2.yaml` is the checked-in template). `labtest` proves combined, RADIUS-only, and TACACS-only readiness. Secrets stay on the host; they are not baked into images.

### Tests

- RADIUS conformance registries attach executable evidence. MVP MUST rows are `PASS` except Access-Challenge (`DEFERRED_MAY`). Independent `internal/radius/testclient` talks to a live UDP listener. External `radclient` is SKIP when the peer is not installed. RADIUS benches are recorded in `benchmarks/budgets.yaml`.

### Security

- Bump the Go toolchain to **1.25.13** for stdlib fixes published 2026-08-13 (`encoding/asn1` GO-2026-5972, `net/http` GO-2026-5026, `net` GO-2026-5942, `encoding/xml` GO-2026-6088).
- Distinct RADIUS shared-secret purpose, canaries, and closed metric labels (no User-Name, peer IP, or `client_id` on RADIUS series).
- Gitleaks allowlists published RADIUS RFC/lab vectors under `testdata/protocol/radius/` only (not live Compose secrets).

### CI

- GitHub Pages deploy no longer tries to create the site with `GITHUB_TOKEN` (`configure-pages` `enablement: true` fails with `Resource not accessible by integration`). The site is enabled once by a repo admin; `make docs-check` rejects the forbidden enablement input.

### Documentation

- [ADRs 0013](https://github.com/hilather/go-lab-tacacs-mcp/blob/main/docs/decisions/0013-add-radius-to-existing-taclab-process.md)–[0018](https://github.com/hilather/go-lab-tacacs-mcp/blob/main/docs/decisions/0018-preserve-product-and-module-names-for-first-radius-release.md) accepted: RADIUS is in-process in `taclabd` but **not advertised as complete**.
- [docs/OPERATOR.md](https://github.com/hilather/go-lab-tacacs-mcp/blob/main/docs/OPERATOR.md) — RADIUS onboarding, silent-discard troubleshooting, v1/v2 migration, upgrade/rollback, residual limits.
- [docs/CONFIGURATION.md](https://github.com/hilather/go-lab-tacacs-mcp/blob/main/docs/CONFIGURATION.md) and [docs/CANONICAL_DESIGN.md](https://github.com/hilather/go-lab-tacacs-mcp/blob/main/docs/CANONICAL_DESIGN.md) residual limits match shipped behavior (no stub replies; export convert is `normalize=true`).
- [docs/RADIUS_CONFORMANCE.md](https://github.com/hilather/go-lab-tacacs-mcp/blob/main/docs/RADIUS_CONFORMANCE.md) — human contract parallel to TACACS. TACACS `make check-registries -release` is unchanged.
- [docs/QUICKSTART.md](https://github.com/hilather/go-lab-tacacs-mcp/blob/main/docs/QUICKSTART.md), [docs/BASELINE.md](https://github.com/hilather/go-lab-tacacs-mcp/blob/main/docs/BASELINE.md), [docs/LAB_DEPLOYMENT.md](https://github.com/hilather/go-lab-tacacs-mcp/blob/main/docs/LAB_DEPLOYMENT.md), [docs/INTEROP.md](https://github.com/hilather/go-lab-tacacs-mcp/blob/main/docs/INTEROP.md).
- GitHub Pages site at `https://hilather.github.io/go-lab-tacacs-mcp/` (`site/`).

## [1.0.0] — 2026-08-13

First tagged lab-appliance release. Module `github.com/hilather/go-lab-tacacs-mcp`. Image `ghcr.io/hilather/go-lab-tacacs-mcp`. This section is the full high-level delta from an empty repository.

### Protocol

- RFC 8907 core AAA: ASCII LOGIN, PAP, CHAP, MS-CHAP v1/v2, ENABLE (type ignored), ASCII CHPASS.
- Authorization: separate service and command evaluators, full common AV dictionary, vendor pairs preserved.
- Accounting: START, STOP, WATCHDOG, WATCHDOG+update; invalid flags → ERROR; SUCCESS only after ring accept.
- Legacy obfuscation, per-client secrets, single-connect, dual-stack LPM, fail-closed match ties.
- RFC 9887 TLS 1.3 mTLS on a distinct port; UNENCRYPTED required; no obfuscation; no 0-RTT; CRL + resume re-check.

### Compatibility

- SENDPASS / SENDAUTH / FOLLOW rejected or never emitted (`N/A_RFC_DEPRECATED`).
- Ticket lifetime: `0` or `168h` only ([ADR 0005](https://github.com/hilather/go-lab-tacacs-mcp/blob/main/docs/decisions/0005-ticket-lifetime.md)).
- No TLS 1.3 cipher YAML ([ADR 0004](https://github.com/hilather/go-lab-tacacs-mcp/blob/main/docs/decisions/0004-tls13-cipher-policy.md)).
- No RFC 7924 Cached Information ([ADR 0003](https://github.com/hilather/go-lab-tacacs-mcp/blob/main/docs/decisions/0003-cached-information.md)).
- External PSK / RPK deferred ([ADR 0006](https://github.com/hilather/go-lab-tacacs-mcp/blob/main/docs/decisions/0006-external-psk-rpk.md)).
- No `config.import`. Overlay is memory-only.

### Security

- Argon2id login/ENABLE; separate challenge secrets ([ADR 0002](https://github.com/hilather/go-lab-tacacs-mcp/blob/main/docs/decisions/0002-password-kdf.md)).
- Typed secrets; canary matrix; reuse warning without exported fingerprints.
- Lab static bearer vs MCP OAuth PRM ([ADR 0010](https://github.com/hilather/go-lab-tacacs-mcp/blob/main/docs/decisions/0010-lab-static-bearer.md)).
- ASCII/PAP enablement is documented, not a compile warning ([ADR 0012](https://github.com/hilather/go-lab-tacacs-mcp/blob/main/docs/decisions/0012-ascii-pap-enablement-warning.md)).
- Bump `golang.org/x/text` to v0.39.0 (GO-2026-5970) and the Go toolchain to 1.25.12 for stdlib crypto/net fixes.
- Gitleaks allowlists published RFC MS-CHAP test vectors in `internal/credentials/testdata/` only.

### Admin surfaces

- REST `/api/v1` + OpenAPI 3.1 + embedded React UI.
- MCP 2026-07-28 Streamable HTTP on `POST /mcp` via `github.com/modelcontextprotocol/go-sdk` v1.7.0. Lab bearer, origin policy, and URI-only `subscriptions/listen` stay in-tree ([ADR 0011](https://github.com/hilather/go-lab-tacacs-mcp/blob/main/docs/decisions/0011-mcp-thin-adapter-go-124.md)).
- REST/MCP parity harness for `PARITY_REQUIRED` operations.

### Lab

- Optional Containerlab + Cisco IOL integration lab (`make cisco-lab`). Skips with an equipment-gap message when the operator image or Containerlab is absent; never vendors Cisco binaries. Live IOL drive uses the host `ssh` client (not `golang.org/x/crypto/ssh`).

### CI

- Cancel stale workflow runs; per-job timeouts; checksum-pinned gitleaks; `govulncheck` pinned; compose-lab on pull request, `main`, and tags.
- Agents must watch CI after every push and after every release tag ([AGENTS.md](https://github.com/hilather/go-lab-tacacs-mcp/blob/main/AGENTS.md) §9). A red tag is a release blocker: investigate, harden CI, then retag or patch-tag.
- Every tag publishes CHANGELOG-based release notes (all high-level changes since the previous tag) plus Ubuntu 24.04 and Rocky Linux 9 images.

### Deployment

- Non-root, read-only-root Compose lab; host 49 / 300 / 8080; TLS-only overlay.
- `make lab-test` LAB-* suite, restart restores baseline.

### Performance

- First freeze in `benchmarks/budgets.yaml` (Intel i7-8750H, Go 1.24.5).
- 10% latency / 15% alloc regression policy. Argon2id excluded from `make bench`.
- 10-minute 250-conn soak is an operator procedure, not a CI number in this freeze.

### Interop

- Required software peer: in-tree `internal/tacacs/testclient` (separate codec).
- Cisco and second-NOS rows: **skipped** unless the operator supplies an IOL image (`make cisco-lab`). See [docs/INTEROP.md](https://github.com/hilather/go-lab-tacacs-mcp/blob/main/docs/INTEROP.md).

### Documentation

- Operator guide, maintenance policy, interop notes, generated conformance report with evidence IDs.
- `make check-registries` now includes the `-release` MUST/SHOULD gate.
