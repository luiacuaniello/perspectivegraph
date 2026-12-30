# Contributing to PerspectiveGraph

Thanks for your interest! PerspectiveGraph is Apache-2.0 and built to be extended.

**Looking for somewhere to start?** The
[`help wanted` and `good first issue`](https://github.com/luiacuaniello/perspectivegraph/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22%2C%22good+first+issue%22)
labels mark work that is scoped and self-contained - each issue says what "done" looks
like - and `good first issue` the ones that need no prior knowledge of the engine. For
anything on the
[roadmap](ROADMAP.md), open an issue first so we can agree on the shape before you write
code.

## Layout

```
backend/                 Go backend (CGO_ENABLED=0 → static binary, pure-Go resolver)
  cmd/perspectivegraph/  entry point; wires every layer. Also the subcommands -
                         `gate`, `ingest`, `redteam`, `mcp`, ... - one file each;
                         `perspectivegraph help` lists them.
  internal/
    ingestion/           webhook server + collectors: trivy, semgrep, custodian,
                         falco, build, supplychain, k8s, cloudnet, iam, sso, dataclass,
                         eks, lambda, apigateway, and terraform (plans, for the gate)
    connector/           agentless pull connectors (AWS and Kubernetes live,
                         Azure fixtures)
    impact/              the merge gate's question: what a change adds to the estate
    redteam/             AWS policy-simulator oracle (`redteam`, `-compare`)
    benchmark/           CloudGoat-shaped precision/recall battery
    labrecord/           the latest result of each lab run against a real AWS account
    mcp/                 read-only MCP server over the GraphQL API
    ai/                  optional Claude / OpenAI-compatible assistant
    broker/              NATS JetStream wrapper (stream/consumer, dead-letter, backoff)
    normalization/       identity resolution (join confidence) → graph upsert
    graph/               Store interface + memory, plain-table & Apache AGE backends + per-tenant Manager
    analyzer/            path traversal, scoring, Monte Carlo risk, k-shortest, what-if,
                         history/MTTR, TTL pruning, leader-gated side effects
    policy/              architectural invariants (forbidden graph shapes)
    attck/               MITRE ATT&CK technique mapping per edge type
    remediation/         K8s NetworkPolicy / Terraform generation (rule + hint registries)
    detection/           Falco + Sigma detection-as-code generation
    compliance/          NIST OSCAL assessment-results export
    action/              GitHub/GitLab PR/MR commenters (shared base)
    notify/              drift-alert webhook (Slack/generic)
    threatintel/         CISA KEV + FIRST EPSS enrichment
    search/              optional OpenSearch full-text index
    api/                 GraphQL BFF + REST (suppress/ticket/validation/export), CORS
    auth/                ingest HMAC, bearer tokens (hash/expiry/app-scope), OIDC/JWT, RBAC
    audit/               tamper-evident hash-chained audit log
    cryptostore/         AES-256-GCM at-rest encryption for the stores + audit log
    exportsign/          Ed25519 detached signatures for OSCAL/SIEM exports
    secwatch/            sliding-window detector (auth lockout + exfiltration alerts)
    suppress/ ticket/    governance stores, file-backed or in PostgreSQL (triage,
    validation/ history/   ticketing, red-team verdicts, posture/MTTR trend)
    pgmigrate/           ordered, versioned schema changes for those stores
    ratelimit/ metrics/  per-IP token bucket; Prometheus metrics
    httpx/ leader/       shared JSON-HTTP client; Postgres advisory-lock leader election
    config/              env-based config (12-factor), and the tests that hold the
                         deploy surfaces and the documentation to it
  pkg/ontology/          shared node/edge vocabulary + Event envelope
  testdata/              sample scanner output for `make seed` (+ Go fuzz corpus)
frontend/                React + Vite + Tailwind + Cytoscape dashboard
                         (light/dark theming via CSS vars; inline SVG icon set, no emoji)
deploy/helm/perspectivegraph/  Helm chart
deploy/postgres/         the Postgres+AGE image and its init SQL
deploy/aws/              the read-only role the AWS connector reads with
                         (CloudFormation and Terraform)
deploy/caddy/ backup/    the single-VM recipe's TLS proxy and backups
deploy/observability/    Prometheus alerts and a Grafana dashboard
deploy/redteam-lab/      the specification of the exploitation lab (not built)
docs/                    the manual; site/ builds docs.a3thinker.it from it
scripts/                 what the Makefile and CI run: the labs, the smoke tests
```

That is the map, not the territory: `backend/internal` has more packages than fit here,
and each opens with a comment saying what it is for (`go doc ./internal/<package>`).

## Dev loop

| Command | What it does |
|---|---|
| `make up` | Starts Postgres+AGE with Docker Compose. |
| `make run-backend` | Runs the Go backend with the bus inside it. Without Postgres it keeps the graph in memory. |
| `make run-frontend` | Runs the Vite dev server on `:5173`. |
| `make seed` | Feeds sample data, and ranked attack paths appear. |
| `make seed-discovery` | Feeds a topology of Kubernetes, cloud network, IAM and SSO, which the collectors discover. |
| `make test` | Runs the Go tests, with CGO off, as the released binaries are built. |
| `make test-race` | Runs them under the race detector, as CI does. It needs a C compiler. |

> The backend builds with `CGO_ENABLED=0` (see the Makefile) for static binaries
> and Go's pure-Go resolver. Keep new dependencies pure-Go so this holds.

> The broker's integration tests need a NATS server, and skip without one: the compose
> stack runs none, since the bus is inside the backend. Start one for them with
> `docker run --rm -p 4222:4222 nats -js`, or point `PERSPECTIVE_TEST_NATS_URL` at yours;
> CI starts its own.

### Checks CI runs - run them locally before a PR

The backend, with Go 1.27: build, vet and tests, the tests again under the race detector, which
needs cgo and is slower, then known vulnerabilities in the dependencies and insecure code. The
last line checks the Caddy that the single-VM recipe builds, a module of its own:

```bash
cd backend
GOTOOLCHAIN=go1.27.5 CGO_ENABLED=0 go build ./... && go vet ./... && go test ./...
GOTOOLCHAIN=go1.27.5 CGO_ENABLED=1 go test -race ./...
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
go run github.com/securego/gosec/v2/cmd/gosec@v2.31.0 -exclude=G104 ./...   # "Golang errors" count too
(cd ../deploy/caddy && go run golang.org/x/vuln/cmd/govulncheck@latest ./...)
```

The frontend, from the repository's folder: types, build and unit tests:

```bash
cd frontend && npx tsc --noEmit && npm run build && npm test
```

CI also runs **gitleaks** (secret scan), `npm audit`, a Trivy image scan, and an
AGE-store + leader-election integration job against a real Postgres, where the
governance stores and leader election run under the race detector too.

## Adding a new collector

This is the most common contribution. The `trivy` and `semgrep` packages are
worked examples. To add, say, a Checkov (IaC) collector:

1. Create `backend/internal/ingestion/checkov/checkov.go`.
2. Implement the `ingestion.Collector` interface: `Source() string` and
   `Parse(io.Reader, ingestion.Options) ([]ontology.Event, error)`. Use
   `Options.Repository`/`RepoSlug` when the tool's output doesn't self-identify the asset.
3. Map the tool's findings onto the **ontology** (`pkg/ontology`) - reuse
   existing node labels and edge types; propose new ones in a PR if needed
   (e.g. Semgrep added `Weakness`). Keep edges oriented in the direction of
   attack progression. If the hop is an adversary action, add its MITRE ATT&CK
   mapping in `internal/attck`.
4. Register it in `cmd/perspectivegraph/collectors.go`, in `allCollectors()`: the one
   list the ingest server and the merge gate's local mode share, so that a report
   analysable through one is analysable through the other.
5. Add a sample report under `testdata/`, a **table test**, and a **fuzz target** in
   `internal/ingestion/fuzz/fuzz_test.go`, where every collector has one: a parser eats
   untrusted webhook bytes, so it must never panic and never emit a malformed node/edge.
6. Name the new endpoint in [`docs/API-STABILITY.md`](docs/API-STABILITY.md), which
   lists what will not break without a major version (a test fails until it is there),
   and give it a snippet beside the other sources in
   [the onboarding runbook](docs/manual/onboarding.md#2-per-source-snippets).

Collectors must produce **stable node IDs** (`ontology.NewID`) so the graph
deduplicates instead of creating parallel nodes. That is what lets findings from
different tools correlate onto the same asset.

## How this project is written

PerspectiveGraph is developed by a human working with Claude (Anthropic). Design
decisions, the threat model and what ships are the maintainer's; a large share of
the implementation and its tests were written in that collaboration. It is said here
so it does not have to be taken on trust: the gates above are what the project asks to
be judged on, and they run on your machine. Contributions written the same way are
welcome; hold them to the same gates.

## Signing your work

Every commit must carry a `Signed-off-by:` line. It is the
[Developer Certificate of Origin](DCO) - the full text is in this repository, so what you
are certifying is not behind a link - and it says, in short, that you wrote the change or
otherwise have the right to submit it under this project's licence.

`-s` adds the line, with the name and the address git has for you:

```bash
git commit -s -m "fix: ..."
```

A DCO rather than a CLA on purpose: a CLA is a document somebody's legal team has to
approve before a first contribution, which is where most drive-by fixes die. A DCO is a
statement you make in the commit, with nothing to sign and nobody to email.

CI checks it on every pull request. If you forgot, repair the branch rather than adding a
new commit on top:

```bash
git rebase --signoff origin/main
git push --force-with-lease
```

Bot commits are exempt: Dependabot signs its own, and release-please's release commits
carry no human authorship to certify - failing every release on a certification nobody is
making would be theatre rather than provenance.

## Dependency licences

CI fails on a dependency whose licence is outside a permissive allowlist (Apache-2.0, MIT,
BSD-2-Clause, BSD-3-Clause, ISC) - for Go and for the frontend's production dependencies
alike. This project ships binaries and images under Apache-2.0, so what it redistributes
has to be checkable rather than assumed, and a transitive copyleft dependency normally
arrives in a routine bump rather than in a reviewed decision.

Anything outside that list stops the build so a human decides. If your change needs such a
dependency, say why in the pull request rather than widening the list quietly.

## This repository's own licensing

Every file here is covered by [REUSE.toml](REUSE.toml), in the form
[REUSE](https://reuse.software) defines: it is the project's own, under Apache-2.0, unless an
annotation says otherwise, and the text of every licence it names is in [LICENSES/](LICENSES).
A new file of yours needs nothing. A file you bring from elsewhere - a vendored snippet, an
image, a fixture copied from another project - needs its own annotation in REUSE.toml, or SPDX
headers of its own, naming its author and its licence. CI runs `reuse lint` and fails on a
licence named without its text.

## Conventions

- **Go:** `gofmt`, `go vet`, **`gosec`** clean. Justify an unavoidable gosec
  finding inline with `// #nosec Gxxx -- why it's safe`, never a blanket exclude.
  Tests (and a fuzz test for parsers) for new logic. New deps must be pure-Go.
- **Frontend:** must pass `tsc`, `build`, and `npm test`, which checks the types of the
  tests and runs them. Use the inline SVG icon set (`components/icons.tsx`) - **no emoji in the UI**; colors come from the
  CSS-variable design tokens (so light/dark both work), not hardcoded hex.
- **Running the stack while you work:** `make demo` runs the *published* images, so it
  will not show your changes. Use **`make demo-build`** (or `make up-full`), which builds
  the backend and dashboard from your working tree.
- **Frontend dependencies:** install with `npm ci` (`make install-frontend`), and to
  add or update one, edit `package.json` and run **`make lockfile`** - never a bare
  `npm install`. CI and the release image both use `npm ci`, so the build is
  reproducible and the SBOM and SLSA provenance describe what is actually shipped.
  `make lockfile` regenerates the lockfile inside the same Linux image the release
  build uses, because npm records the transitive dependencies of optional
  platform-specific packages only for the platform it runs on: regenerating on macOS
  silently drops entries the Linux build needs, and `npm ci` then fails in CI.
- **NATS and Keycloak are pinned in several files, and Dependabot updates one.** It moves
  NATS in the chart's `values.yaml` and Keycloak in `docker-compose.yml`; the same tag and
  digest also sit in files no Dependabot ecosystem reads, and a Go test fails until they
  match. On the pull request's branch, `make sync-pins` carries the pin across.
- **Node is pinned once, and npm comes with it.** The only place Node is named is the
  build stage of `frontend/Dockerfile`, by exact version and digest; the npm in use is the
  one that Node ships. CI's `setup-node` and `make lockfile` read it through
  `scripts/node-image.sh`, so a Dependabot bump of that line is a complete one; to change
  Node by hand, change that line and nothing else. Nothing installs npm over it:
  `npm install -g npm@x` pins a version but fetches it unauthenticated, which is a
  supply-chain regression (OpenSSF Scorecard reports it as an unpinned dependency) where
  the image digest is a cryptographic pin. A Go test fails if Node is written out anywhere
  else, if the tag floats, or if a global npm install comes back. `engines.npm` records
  what that Node ships: CI fails if the pinned Node brings a different npm, and if your
  own npm differs you get an `EBADENGINE` warning - the intended signal.
- **Docs + Postman:** every user-facing feature updates the docs and
  `.env.example` **and** the Postman collection
  (`docs/perspectivegraph.postman_collection.json`). `README.md` is the landing
  page - keep it short; the depth (architecture, scoring, deploy, onboarding
  runbook) lives in the pages under [`docs/manual/`](docs/manual/), indexed by
  [`docs/MANUAL.md`](docs/MANUAL.md). Those files are also the source of
  [docs.a3thinker.it](https://docs.a3thinker.it): edit them as usual, and the Docs
  workflow checks every link and publishes the site on merge (see `site/README.md`).
- **Security:** this tool is a map of how to attack the org, so don't weaken its
  own controls (ingest HMAC, API auth/RBAC, audit log, at-rest encryption,
  export signing). Never commit secrets - the gitleaks gate enforces it. Found a
  vulnerability? Report it privately - see [SECURITY.md](SECURITY.md), not a public
  issue or PR.
- **Commits & releases:** [Conventional Commits](https://www.conventionalcommits.org)
  (`feat:`, `fix:`, `docs:`, `chore:`, …) - they drive the automated CHANGELOG and
  versioning (release-please), as [RELEASES.md](RELEASES.md) describes. One fact per
  message line; explain the *why*.
  Enable the bundled git hooks once, so that a bad commit message is caught as you write it
  and a stray secret before you push it:

  ```bash
  git config core.hooksPath .githooks
  ```
