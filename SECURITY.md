# Security Policy

PerspectiveGraph is a DevSecOps tool whose own data - a graph of *how to attack the
org* and a record of who has viewed it - is sensitive. We take the security of the
tool itself seriously and welcome coordinated disclosure of vulnerabilities.

## Supported versions

PerspectiveGraph ships from `main`. Security fixes are applied to the latest released
version and to `main`; there are no long-term support branches, and 1.0 does not create
one - it fixes the *interface*, not a maintenance window. Always run the latest tagged
release (or `main`) to receive fixes.

| Version | Supported |
|---------|-----------|
| latest release / `main` | ✅ |
| older tags | ❌ (please upgrade) |

**[SUPPORT.md](SUPPORT.md) is the full policy**: why there are no backports, the upgrade
contract that makes "run the latest" workable, and how to consume this project where
change control applies.

## Reporting a vulnerability

**Please do not open a public issue, pull request, or discussion for a security
problem** - that discloses it before a fix exists.

Report privately via one of:

1. **GitHub private vulnerability reporting** (preferred): on the repository, go to
   **Security → Report a vulnerability** (GitHub Security Advisories). This keeps the
   report private to the maintainers until a fix is published.
2. If private reporting is unavailable, open a **minimal** public issue that says only
   *"security report - please provide a private contact"* (no details), and a
   maintainer will reach out.

Please include, where you can:

- a description of the issue and its security impact;
- the affected component (backend service, GraphQL/REST API, auth/HMAC, the AGE
  Cypher layer, governance stores / audit log / at-rest encryption, export signing,
  the frontend, the Helm chart, or the action layer);
- a minimal proof-of-concept or the exact request(s) to reproduce;
- the version / commit and how the instance was configured.

**Do not** run tests against systems you don't own, exfiltrate data, or degrade a
service while investigating. Use a local instance (`make up-full`) for any PoC.

## What to expect

- **Acknowledgement** within **3 business days**.
- An initial **assessment / severity triage** within **7 business days**.
- A **fix in a public release**, measured from the day the report is confirmed:

  | Severity (CVSS) | Target |
  |---|---|
  | Critical | **7 days** |
  | High | **30 days** |
  | Medium / Low | the next release that suits it |

- We work with you on a fix and a coordinated disclosure date. We'll credit you in
  the advisory and release notes unless you prefer to remain anonymous.

Those are targets held by one maintainer, not a purchased SLA: if one is going to slip,
the advisory says so rather than the date quietly moving. The fix lands on the newest
release only - there are no backports, and [SUPPORT.md](SUPPORT.md) explains what stands
in their place.

Please give us a reasonable window to ship a fix before any public disclosure.

## How a fix is disclosed

Every confirmed vulnerability gets a GitHub Security Advisory, whoever found it: a
reporter, or the maintainers' own review. We request a CVE for an advisory when someone
needs one: say so in your report, or open an issue once the advisory is public. The
advisory names the versions affected and the version that fixes it, so an operator can
tell whether a deployment is exposed without reading the code. They are listed on the
[advisories page](https://github.com/luiacuaniello/perspectivegraph/security/advisories).

The release that carries a fix says so where each kind of user looks:

- its release notes link the advisory next to the fix;
- that version of the Helm chart sets `artifacthub.io/containsSecurityUpdates: "true"`
  and lists the fix under `artifacthub.io/changes` with `kind: security`, so Artifact Hub
  marks it as a security update. The next release drops both, or every later version
  would claim the same fix;
- the advisory is published with the release, not before: until then it stays a
  private draft.

## Scope

**In scope** - vulnerabilities in PerspectiveGraph itself, for example:

- authentication/authorization bypass (bearer tokens, OIDC/JWT, per-application
  RBAC), ingest HMAC verification, or the auth-lockout logic;
- Cypher/SQL injection into the Apache AGE store, or any injection via ingested
  scanner data;
- tampering with or forging the tamper-evident audit log, or breaking at-rest
  encryption / export signature verification;
- cross-tenant or cross-application data leakage;
- SSRF, RCE, path traversal, or denial of service in the backend or collectors;
- secrets disclosure (in logs, errors, exports, or the repository).

**Out of scope:**

- vulnerabilities in the *scanners and sources* whose output you ingest (report
  those to their projects) - though a parsing bug in **our** collector is in scope;
- vulnerabilities in third-party dependencies with no demonstrated impact here
  (we track these with `govulncheck` + Trivy in CI);
- findings that require an already-compromised host, a misconfiguration the docs
  explicitly warn against, or physical access;
- missing hardening that is configurable and documented (see below) rather than a
  flaw - e.g. running with auth disabled in an untrusted network.

## Running PerspectiveGraph safely

Because the tool maps how to breach the org, **harden any deployment reachable
beyond a trusted boundary**. See the [threat model](docs/THREAT-MODEL.md) for the
full trust-boundary and asset analysis and the operator checklist. The controls below are built in and documented in the
[manual's "Application hardening" section](./docs/manual/security.md#application-hardening) and in
[`.env.example`](./.env.example):

- **`API_TOKENS` / OIDC** - bearer auth with role + per-application RBAC (tokens
  support expiry and `sha256$`-hashed-at-rest storage).
- **`INGEST_HMAC_SECRET`** - signed ingestion so scanner data can't be forged.
- **`STORE_ENCRYPTION_KEY`** - AES-256-GCM at-rest encryption of the file-backed
  governance stores and the audit log, with a random key of 64 hex characters (a
  production deployment refuses a passphrase). A record the key did not seal is refused;
  `perspectivegraph seal-stores` seals, once, what was written before the key. The graph,
  and everything else in PostgreSQL but the details of the audit records, needs the
  database's or the disk's own encryption.
- **`EXPORT_SIGNING_KEY`** - Ed25519-signed OSCAL/SIEM exports a consumer can verify.
- **`AUDIT_LOG_PATH`** - tamper-evident, hash-chained audit log of reads and writes
  (verify with `perspectivegraph verify-audit <file>`, or `verify-audit -postgres` when
  `GOVERNANCE_BACKEND=postgres` puts the chain in the database instead).
- **`AUTH_LOCKOUT_THRESHOLD` / `EXFIL_ALERT_THRESHOLD`** - brute-force lockout and
  exfiltration alerting.

A default Helm install is authenticated: the chart runs the production profile and will
not render until the API credential and the ingest secret have a source (generated,
your own Secret, or values). Only the demo profile, asked for by name
(`backend.env=demo`, or `make demo`), runs open, for a trusted-cluster trial; the process
logs a loud warning, and the Helm chart prints one in its notes, whenever auth or
persistence is left off.

## Our own supply chain

The project holds itself to the bar it sets: CI runs `gosec` (SAST), **CodeQL**
(semantic taint analysis of the Go and TypeScript code, and of the workflows themselves),
`gitleaks` (secret scan), `govulncheck` (on the engine and on the Caddy the single-VM
recipe builds), and a Trivy image scan; backend images are distroless, non-root,
read-only-rootfs, and digest-pinned. GitHub Actions are pinned to commit SHAs, and
Dependabot keeps them current along with every base image and the compose files' images; a
test fails when a Dockerfile has no Dependabot entry. An OpenSSF Scorecard workflow tracks
the repo's posture.

The collector **parse boundary** - where attacker-influenceable scanner/cloud/cluster
dumps become events - is **fuzzed** (`internal/ingestion/fuzz`, Go native fuzzing, OSS-Fuzz
compatible): the seed corpus runs on every CI build, a scheduled **Fuzz** workflow
explores each target for minutes weekly (and on ingestion changes), and `make fuzz` (or a
deep `go test -fuzz`) hunts panics and unbounded work on malformed input locally.

Released images (`v0.3.0` onward, on `ghcr.io/luiacuaniello/`) are **signed with
cosign keyless**, ship an **SPDX SBOM** (attested to the image and attached to the
GitHub release), and carry a **SLSA build-provenance** attestation. Verify before you
run them. `IMG` is the release you run; the dashboard and database images
(`perspectivegraph-dashboard`, `perspectivegraph-postgres`) verify the same way. The three
commands check the signature (who built it, in which workflow), the SBOM attestation and the
SLSA build provenance:

<!-- x-release-please-start-version -->
```bash
IMG=ghcr.io/luiacuaniello/perspectivegraph:v1.44.1
ID_RE="^https://github.com/luiacuaniello/perspectivegraph/.github/workflows/"
ISSUER=https://token.actions.githubusercontent.com

cosign verify --certificate-identity-regexp "$ID_RE" --certificate-oidc-issuer "$ISSUER" "$IMG"

cosign verify-attestation --type spdxjson \
  --certificate-identity-regexp "$ID_RE" --certificate-oidc-issuer "$ISSUER" "$IMG"

gh attestation verify "oci://$IMG" --repo luiacuaniello/perspectivegraph
```
<!-- x-release-please-end -->

The release **binaries** carry the same two guarantees as files attached to the release, so
they can be checked with cosign alone and offline: `SHA256SUMS.sigstore.json` signs the
checksum file covering every archive, and `perspectivegraph.intoto.jsonl` is the SLSA build
provenance for all of them. The workflow verifies both before it uploads anything, and so can
you - one signature check covers every archive, and the provenance names the workflow run that
built them:

```bash
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp 'https://github.com/luiacuaniello/perspectivegraph/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS && sha256sum -c SHA256SUMS --ignore-missing

cosign verify-blob-attestation --bundle perspectivegraph.intoto.jsonl --new-bundle-format \
  --type https://slsa.dev/provenance/v1 \
  --certificate-identity-regexp 'https://github.com/luiacuaniello/perspectivegraph/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  perspectivegraph_darwin_arm64.tar.gz
```

Releases made before these files existed carry the same signature as `SHA256SUMS.bundle`, which
every release still publishes.
