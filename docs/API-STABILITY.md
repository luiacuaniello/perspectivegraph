# API stability and compatibility

PerspectiveGraph follows [Semantic Versioning](https://semver.org). This document
declares the **stable public surface** and the compatibility rules that govern it, so you
can build on it and know what a version bump means.

> **As of 1.0 these rules are in force.** The surface below will not break without a
> **major** bump, with one exception: a fix for a security problem, or for one that loses
> data, may change a default or refuse something that was accepted before, in a minor or a
> patch release. Each one has a section in [UPGRADING.md](UPGRADING.md), with who is affected
> and what to do. Every change is called out in the [CHANGELOG](../CHANGELOG.md).
> The GraphQL schema was already held to them before 1.0 - it is machine-guarded, see
> "Enforcement" - so this is a promise the tests have been keeping for some time, not one
> made on the day.
>
> 1.0 is a statement about the **interface**, not about the model's accuracy. The engine's
> probabilities have still not been calibrated against field outcomes (the
> [README](../README.md) says so up front, and the reliability panel withholds a verdict
> until real outcomes exist). A stable API and an unvalidated model are different claims,
> and only the first is being made here.

## The stable surface

1. **GraphQL query API** (`POST /graphql`, a JSON body sent as `application/json`; a
   `GET` with the query in the URL is read too). The contract is frozen in
   [`docs/api/schema.graphql`](api/schema.graphql). Adding a type, a field, or an
   *optional* argument is backward-compatible (**minor**). Removing or renaming a field,
   removing an enum value, making an argument required, or narrowing a return type is
   **breaking** (**major**).
2. **Ingest event contract.** The JSON accepted by `POST /ingest/events` - the
   `ontology.Event` / `Node` / `Edge` shape - and the scanner endpoints
   `POST /ingest/<source>` (`trivy`, `semgrep`, `custodian`, `falco`, `build`, `k8s`,
   `cloudnet`, `iam`, `supplychain`, `sso`, `dataclass`, `eks`, `lambda`, `apigateway`),
   together with the optional query parameters those endpoints read (`repo`, `slug`,
   `pr`, `sha`, `account`, `cluster`, `snapshot`). New *optional* fields and
   parameters are minor; removing or renaming one, or changing its meaning, is breaking.
   The node-label and edge-type **vocabulary is closed** (listed in
   [`pkg/ontology/labels.go`](../backend/pkg/ontology/labels.go) and in
   [the manual](manual/how-it-works.md#the-ontology)): a value outside it is rejected with `400`. Adding a label or
   an edge type is minor; removing one is breaking.
3. **Operational endpoints.** `GET /healthz`, `GET /metrics` (the `perspectivegraph_*`
   metric names), `GET /auth/config` (the fields the dashboard login gate reads), and
   `GET /auth/me` (the fields the dashboard reads to decide which actions to offer).
4. **Configuration.** The environment-variable **names and semantics** documented in
   [`.env.example`](../.env.example). A new opt-in knob with a safe default is minor;
   renaming or removing a variable, or changing a default in a way that alters behavior, is
   breaking, except in a fix of the kind named above.
5. **CLI.** The subcommands `perspectivegraph help` lists, and their documented flags:
   `gate`, `ingest`, `redteam`, `mcp`, `awscollect`, `verify-audit` (`<file>`, or
   `-postgres` and `-tenant`), `seal-stores` (`-dry-run`), `copy-graph` (`-tenant`, `-all`,
   `-dry-run`), `healthz`, `importverdicts`, `ingestreal`, `andprobe`, `genload`,
   `genverdicts`, `version` and `help`. For `gate` the **exit code** is part of it,
   because a pipeline branches on nothing else: `0` clean, `1` blocked, `2` not
   analysed, `3` the gate itself failed. A new subcommand or flag is minor; removing or
   renaming one, or changing what an exit code means, is breaking.
6. **The merge gate's action.** The inputs and outputs of [`action.yml`](../action.yml),
   as used through the floating major tag (`luiacuaniello/perspectivegraph@v1`), and the
   `terraform` source the gate reads beside the scanner ones. A new input with a default
   that keeps the behaviour is minor; removing or renaming an input or an output, or
   changing a default so that a pipeline's verdict changes, is breaking.

## Not covered (may change without a major bump)

- **Anything marked experimental** in the schema or the docs.
- **The Go packages under `internal/`** - implementation detail, not an importable API. No
  source-compatibility guarantee for code that imports them.
- **The REST endpoints not named above**: `/suppressions`, `/tickets`, `/validations`,
  `/remediation/pr`, `/gate/impact`, `/export/...` and `/ai/...` on the API port, and
  `/connectors` on the ingest port. The manual describes them, and the CHANGELOG lists what
  changes in them.
- **Exact scores, orderings, and AI-generated wording.** The numbers move as the models and
  calibration improve; the *shape* of the response is what is stable, not the values.
- **Log lines, the demo seed data, Helm chart internals, and metric label cardinality.**

## Deprecation policy

Before a stable field, endpoint, flag, or variable is removed:

1. it is marked deprecated - GraphQL fields with `@deprecated`, everything else with a note
   in the docs and the CHANGELOG;
2. it keeps working for **at least one minor release**;
3. it is removed only in a **major** version bump.

Deprecations and removals are always listed in the [CHANGELOG](../CHANGELOG.md).

## Enforcement

The GraphQL schema is the one part of the contract that is **machine-guarded today**:
`docs/api/schema.graphql` is a snapshot, and `TestGraphQLSchemaSnapshot`
(`backend/internal/api`) re-renders the live schema and fails CI on any drift. A contract
change is therefore always a deliberate, reviewed act - regenerate the snapshot on purpose
with:

```bash
cd backend && UPDATE_SCHEMA=1 go test ./internal/api -run TestGraphQLSchemaSnapshot
```

Review the resulting diff: an additive change is fine on a minor bump; a removal, rename, or
narrowing is breaking and waits for a major.

For the ingest endpoints and the CLI, a test holds this document to the binary:
`TestAPIStabilityNamesWhatTheBinaryAnswersTo` (`backend/cmd/perspectivegraph`) fails when a
scanner endpoint or a subcommand exists and is not named above, so the list cannot fall
behind what ships. Configuration is held the same way against
[the reference](manual/configuration.md) and `.env.example` (`backend/internal/config`).

What those surfaces *mean* - the event contract's fields, a flag's behaviour, the action's
inputs - is governed by this policy and by code review; extending the machine guard to
them is tracked as follow-up work.

## Raising a compatibility concern

If a release breaks something you depended on that this document calls stable, please open
an issue - that is a bug, not an expected change.
