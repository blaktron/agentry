# Contributing to Agentry

Agentry is a security product, so the bar for changes is a little higher than
usual in two specific places: the scanners and the authorization layer. Almost
everything else is ordinary Go work.

## Before you start

- **Security issues do not go in pull requests.** See [SECURITY.md](SECURITY.md).
- Everyone who takes part follows the [Code of Conduct](CODE_OF_CONDUCT.md).
- Large changes: open an issue first. Protocol and manifest changes go through
  an RFC in `docs/rfcs/` (copy the template, open a PR with the RFC alone).

## Which repository

This repository is the open core: the server, the pipeline, auth, the git
host, the headless deployment and the server's own `/ui/` pages. The hosted
service's site and enterprise build are closed repositories; a bug in the hosted
site's pages, brand or deployment goes to the service's support address, not
to an issue here. The CLI, the desktop app and the MCP server each have their
own public repository, and the QuickAgent template is a public template
repository (see [docs/dev/getting-started.md](docs/dev/getting-started.md)).

## Contributing from outside

Fork, branch from `dev`, open a pull request against `dev`: `dev` is where
changes land, and `main` takes only its promotions (the `branch-model` check
fails any other pull request into `main`). CI runs on the maintainers'
own runners once a maintainer approves the run for a first-time contributor.
Sign off every commit (the DCO, below); keep a change to one concern; say in
the PR what you verified and how. A change that alters documented behaviour
updates the page in `docs/` that describes it in the same PR.

## Development setup

```bash
brew install go postgresql@19 sqlc golangci-lint   # or your platform's equivalent
make db-up                                          # local Postgres on :5477
make dev                                            # migrations + agentryd all on :8080
```

Everyday commands:

| Command | What |
|---|---|
| `make check` | the full gate: generated-code drift, ruleset sync, test inventory, image pins, third-party notices, lint, tests, build |
| `make generate` | regenerate the OpenAPI server and Go client, and sqlc |
| `make notices` | regenerate `THIRD_PARTY_NOTICES` from the Go modules compiled into `agentryd`; run it after a dependency changes (`make notices-check` fails on a stale file) |
| `make test` | Go tests (DB tests need `AGENTRY_TEST_DATABASE_URL`) |
| `make bump-pins` | move each image digest in `deploy/compose/docker-compose.yaml`, the Dockerfiles and the workflows to what its tag serves now (needs the network) |
| `make workflows-check` | no workflow job that a fork's pull request can start runs on a self-hosted runner without the fork guard (needs python3 with PyYAML) |
| `./scripts/acceptance/smoke.sh` | the compiled binary boots and answers its health, readiness, metadata and login routes (the generated Go client's smoke is `TestSmoke`, in `make test`) |
| `./scripts/acceptance/auth.sh` | the authorization matrix, the personal-access-token lifecycle and the audit rows, against a real Postgres |
| `./scripts/acceptance/git.sh` | the git conformance matrix: oversize pushes, wrong credentials and tag permissions are refused |
| `./scripts/acceptance/publish-install.sh` | publish and install round trips, byte-reproducible archives, yank semantics, and no path to `published` that skips the gate |
| `./scripts/acceptance/cli.sh` | the `agentry` CLI against a booted `agentryd`: login, init, validate, publish, install, verify, yank |
| `./scripts/acceptance/gate.sh` | the attack-corpus gate, the state-machine property, offline attestation verification and tighten-only policy |
| `./scripts/acceptance/helm.sh` | the Helm chart lints and renders, and its production shape holds |
| `./scripts/acceptance/invariant-test-names.sh` | every test named as evidence for a security invariant still exists under that name |
| `./scripts/acceptance/ui.sh` | the server's own `/ui/` pages (the sign-in hand-off, device authorize and its exchange, sign-out), driven with curl and a cookie jar |

Docker is optional; `scripts/dev/pg.sh` manages a private Postgres cluster if
you would rather not run a container.

## The rules that matter

**Spec-first for the API.** Edit `schemas/openapi.yaml`, run `make generate`,
then implement the generated interface method. CI fails on generated-code drift
and on breaking changes within `/api/v1`. `make generate` builds the generator
from its own module, `tools/oapi-codegen`; update it there (`cd tools/oapi-codegen`,
`GOWORK=off go get -u tool`, `go mod tidy`), not in the server's `go.mod`.

**Every route declares its authorization.** Add an entry to `routeAuthz` in
`internal/api/authz_routes.go`. A route with no declaration fails CI — that
table is the tenant-isolation control, and the matrix test enumerates it
against every role. If a handler needs authorization the chokepoint cannot
express (platform staff, org reviewer, "not the author"), mark it
`SelfAuthorized: true` and write a dedicated test for it.

A route that is not part of the OpenAPI surface — a root mount, like the
image proxy, git smart HTTP or a probe — declares in
`mountAuthz` in the same file instead: its gate (`MountGate`) and the rate
class it draws from, with a `Why` whenever the gate is `GatePublic` or
the class is one of the two sentinels. Register it through `api.Mount`,
which refuses an undeclared pattern at start-up; the completeness test
enumerates what the mux was actually given rather than what the spec lists,
so a mount registered behind `Mount`'s back fails CI too. Two exceptions,
both deliberate: an extension's routes sit behind a mount point that the
`/api/v1/x/` prefix rule declares and the extension's own matrix enumerates,
and the `git` role's separate mux is not enumerated at all — its mounts go
through `api.Mount`, so the start-up declaration check is what covers them.

**All SQL lives in `internal/store/queries/` and goes through sqlc.** No
string-built SQL anywhere else.

**The core UI can do nothing the API refuses.** A page under `internal/ui`
calls the API in-process with the browser's own session and CSRF token; it
never reaches into the store or around `routeAuthz`. A new page gets a test in
`internal/ui/ui_test.go`, and a new flow gets a step in
`scripts/acceptance/ui.sh`.

**Every scanner rule ships with fixtures.** A rule in `rules/` needs at least
two matching and two non-matching cases, and the non-matching cases must
include a plausible benign lookalike. The loader refuses rules without them.
A new detection technique also needs a fixture pair in
`testdata/attack-corpus/`. Recall regressions and precision regressions both
fail the build; precision matters as much as recall, because an agent *about*
prompt-injection defense has to remain publishable.

**Never write "safe".** Product copy says "scanned", "N findings", "signed".
Static analysis cannot prove an agent safe and we do not imply otherwise. This
is a review point, not a style preference.

**Do not log secrets.** No tokens, PAT values, session ids, or judge inputs in
logs. Audit `detail` fields are for structured facts, not payloads.

## Code style

Match the file you are editing. Beyond that:

- wrap errors with context (`fmt.Errorf("registry: resolve %s: %w", ref, err)`);
- `context.Context` first parameter, threaded through;
- no package-level mutable state;
- document every exported symbol in `pkg/`;
- comments explain constraints and *why*, not what the next line does;
- conventional commits (`feat:`, `fix:`, `perf:`, `security:`, `deps:`, `docs:`,
  `refactor:`, `test:`, `ci:`, `chore:`) — a release's notes are generated
  from the merged pull requests, so the prefix is what a reader sees. It does
  not choose the version: the maintainers do (see "Releasing"). Mark a
  breaking change with `feat!:` or a `BREAKING CHANGE:` footer all the same,
  so the notes say so.

## Tests

The [test coverage guide](docs/testing.md) describes ownership, isolated database
fixtures, real account lifecycles and the named evidence inventory. Regenerate
the inventory when test names or files change; each consolidation PR names the
surviving equivalent evidence for its removals.

New code needs tests at the level where the behaviour lives: table tests for
pure logic, real-Postgres integration tests for stores and handlers, and an
acceptance-script assertion for anything the scripts above cover. Fixtures for
hostile content are text-only, defanged, and use `*.invalid.example` hosts —
never functional malware, never real endpoints, never real secrets.

## Writing

### The register

The docs, the READMEs and this file speak in one register, crisp: you for the
reader and no narrator. A file with no "we" in it does not get one. A claim
about protection names its mechanism in the same sentence or the next one. Not
"strict controls at every layer" but "the gateway serves only the tools the
manifest declared, and traffic leaves through the egress proxy".

Say it, then name it: "the manifest, the file that says what the agent may
touch" on first use, plain "manifest" after. Sentences run 10 to 25 words and
paragraphs 2 to 4 sentences. A sentence passes 30 words only when it is listing
mechanisms.

Hedge where the hedge is the fact: "cannot prove", "reduces" and "today" are
content, not softening. End a section on a next step or a stated limit rather
than a recap. Section numbers and issue ids stay out of product copy and the docs;
a citation of an external standard, such as an RFC section, stays.

The words this prose does not use live in `scripts/prose/never.txt`, and the
check reads them from there. They are reproduced here as data, not as prose:

```
safe                 trusted            leverage
secure               protected          leveraging
secure by default    ensures            trust infrastructure
guarantee            eliminates         enterprise-grade
guaranteed           prevents           peace of mind
Here's the thing     It's worth noting
```

Also out: superlatives about protection, tools written as guardians, landscape
openers, rhetorical questions, adjective triads, bold-colon listicles, closing
kickers, exclamation marks, emoji, `just` and `simply` as minimisers, and the
passive voice where the actor is known. `does not guarantee` is the one form of
those words the register keeps. No word disappears by deleting the sentence
that disclaims it.

### The copy loop

Rewriting a file follows one loop. Copy it to a before file, then audit the
whole file as a reader and with the four unslop scanners. A scanner hit is a
candidate, and a quiet scanner is not a pass.

Pull the constraints out with `extract_constraints.py`, add the sentences the
file carries that may not move, and draft in place with the smallest repair
that fixes what the audit confirmed. Then gate it with
`validate_preservation.py --strict`, `diff_check.py`, the four scanners again
on the result, and `scripts/prose/structure-diff.py` proving every fence,
table, heading, link and inline code span survived byte for byte.

Every script in that loop except `scripts/prose/structure-diff.py` is unslop's,
not this repository's — from the checkout `UNSLOP_DIR=<clone>` names below.
Pass `--strict` first or it does nothing. As a fourth argument it is dropped,
and a run with warnings still exits 0. In the constraints file's place it is
read as a path, and the script dies with a traceback.

A rewrite whose diff passes 40 % or that raises a preservation warning needs
a named sign-off in the pull request.

### The prose check

`scripts/prose/check.sh` runs over the working tree, and `make prose-check`
wraps it. Its blocking half reads three lists. Every sentence in
`scripts/prose/protected.txt` must appear in each file named beside it, with
whitespace collapsed so a line wrap is not a change. Every word in
`scripts/prose/never.txt` is refused unless it sits inside a span allowlisted
in `scripts/prose/allow.txt`, one `<reason> :: <span>` per line.

Fenced blocks, inline code spans and quoted terms are masked before that
search, so a command, a policy key and a quoted term keep their words. The
advisory half runs the unslop battery over the markdown, the server's HTML
templates and the notifier's strings, and never fails a build.
`UNSLOP_DIR=<clone>` points it at a local clone instead of fetching, and
`UNSLOP_SKIP=1` skips that half.

`scripts/prose/check.sh --self-test` proves the check still fails on a softened
posture sentence and on a seeded never-word. The CI job is `prose-check` in
`.github/workflows/ci.yaml`, and it runs both of those with `UNSLOP_SKIP=1`.

A red check is one of two things. A sentence that may not move was softened or
dropped: put it back, or edit `scripts/prose/protected.txt` in the same pull
request if the claim itself changed. Or a never-word reached the prose: reword
it so the mechanism carries the sentence. Where the word belongs, add the span
to `scripts/prose/allow.txt` with its reason, and argue that line in the pull
request.

## Certificate of origin

We use the [Developer Certificate of Origin](https://developercertificate.org/)
instead of a CLA. Sign off your commits:

```bash
git commit -s -m "fix: reject symlinks in the include set"
```

By signing off you state that you wrote the contribution or have the right to
submit it under the project's license.

## Licensing

The project license is MIT ([LICENSE](LICENSE)). Do not add dependencies
under AGPL, and do not import rule content
whose license restricts competing use — both would contaminate the
distribution. New dependencies need a line in the PR
description explaining why an existing one will not do.

## Moving the archive compressor

`pkg/archive.BuildArchive` writes every release's archive, and the zstd encoder
in `github.com/klauspost/compress` shapes its bytes: a new release of that
module can change them for the same files. The digest of the archive is what a
release's signature, its scan and every install bind, and the registry repacks
every upload and refuses one whose claimed digest differs from its own build.
The registry and every client that packs therefore have to use the same
release, and a move is a deliberate, visible change. `TestArchiveGoldenDigest`
in `pkg/archive` pins the bytes of a fixed fixture and fails, with these steps
in its message, when anything that shapes them moves.

1. Move `github.com/klauspost/compress` to the same release in this repository,
   `agentry-cli`, `agentry-desktop` and the enterprise build, in lockstep.
2. Replace `goldenArchiveDigest` in `pkg/archive/golden_test.go` with the
   digest the failing test reports. The test is never loosened or skipped.
3. In `agentry-cli`, give every built-in package a new version with a new line
   in `builtins.lock`: their digests are frozen, and `agentry builtins publish`
   needs the registry's own build to equal the CLI's.
4. Release the core and the CLI together, the desktop with them. A client built
   with the previous release packs a different archive, so the registry refuses
   its uploads with a message telling it to update, and it cannot publish until
   it does.
5. Never rebuild or re-archive a published release. Its archive stays the
   bytes that were signed and scanned; only new versions use the new encoder.

## Releasing

Releases are cut by the maintainers. Each is a `vX.Y.Z` tag (or a
`vX.Y.Z-dev.N` prerelease) with a GitHub Release whose binaries, image and
chart are signed keyless; how to verify them is on
https://docs.secureagentry.net/self-hosting/.
