.DEFAULT_GOAL := help
.PHONY: help chart-install up up-full up-demo up-aws prod-init prod-restore prod-smoke demo demo-needs demo-build demo-run up-search down down-data logs run-backend build-backend test test-race bench bench-age bench-storage bench-cloudgoat kubehound-lab mcp reachability-lab-aws redteam-aws boundary-lab-aws entrypoints-lab-aws public-access-lab-aws terraform-lab-aws tidy run-frontend install-frontend lockfile sync-pins docs-site seed seed-discovery seed-load clean

# CGO is disabled so the Go binaries link statically (Go's pure-Go DNS resolver
# instead of the system one). This also sidesteps a macOS system-linker bug on
# recent Darwin releases. All dependencies are pure Go, so nothing is lost.
GO := CGO_ENABLED=0 go

## help: list available targets
help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/## //' | awk -F': ' '{printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

## up: start infra (Postgres+AGE) via docker compose - the event bus runs inside the backend
up:
	docker compose up -d postgres

## up-full: BUILD + run the whole stack in containers (infra + backend + dashboard on :3000)
up-full:
	docker compose --profile app up -d --build

## up-demo: run the whole stack from the PUBLISHED signed images - no toolchain, no build
up-demo:
	docker compose -f docker-compose.yml -f docker-compose.demo.yml --profile app up -d

## demo: the engine in ~90s - published images, seeded, with the top attack path + its fix (needs Docker, curl and jq)
demo: demo-needs up-demo demo-run

## demo-build: the same demo, but built from this working tree (for contributors)
demo-build: demo-needs up-full demo-run

# Said before anything starts: without jq or curl the seed fails where nobody is looking,
# and the demo ends ninety seconds later on an empty answer.
demo-needs:
	@for tool in docker curl jq; do \
	  command -v $$tool >/dev/null 2>&1 || { echo "make demo needs $$tool on your PATH, and did not find it"; exit 1; }; \
	done

demo-run:
	@echo ""
	@echo "→ feeding sample scanner output (Trivy, Semgrep, Custodian, Falco, K8s, IAM, SSO, supply-chain, data-class)…"
	@$(MAKE) --no-print-directory seed          >/dev/null 2>&1 || true
	@$(MAKE) --no-print-directory seed-discovery >/dev/null 2>&1 || true
	@printf "→ correlating findings into reachable attack paths"
	@n=0; for i in $$(seq 1 30); do \
	  n=$$(curl -s -X POST http://localhost:8080/graphql -H 'Content-Type: application/json' \
	    -d '{"query":"{ attackPaths(limit:1){ id } }"}' 2>/dev/null | jq -r '.data.attackPaths | length' 2>/dev/null); \
	  if [ "$$n" = "1" ]; then break; fi; printf "."; sleep 3; \
	done; echo ""; \
	if [ "$$n" != "1" ]; then \
	  echo ""; \
	  echo "No attack path appeared within 90 seconds, so there is nothing to show."; \
	  echo "The backend's log says why:   docker compose logs backend | tail -40"; \
	  echo "What the seed was answered:   make seed"; \
	  exit 1; \
	fi
	@echo ""
	@echo "════════ TOP ATTACK PATH  (internet → crown jewel, ranked) ════════"
	@curl -s -X POST http://localhost:8080/graphql -H 'Content-Type: application/json' \
	  -d '{"query":"{ attackPaths(limit:1){ priorityLabel priority score runtimeConfirmed nodes{ name label } remediations{ title kind filename } } }"}' \
	  | jq '.data.attackPaths[0]'
	@echo ""
	@echo "→ Open the dashboard: http://localhost:3000  (see the kill chain, then the generated file under Fix)"
	@echo "  'Open fix PR' makes that file a pull request. It needs GITHUB_TOKEN, REPO_ALLOWLIST and a path"
	@echo "  through something reported with ?slug= - see docs/manual/ci-gate.md."
	@echo ""
	@echo "  The 'Accuracy' view reads 'insufficient data' on purpose: no outcomes have been"
	@echo "  recorded, so the scores are estimates, and the page says so instead of inventing"
	@echo "  a verdict. To watch the instrument work, 'make seed-validation' records SYNTHETIC"
	@echo "  verdicts (derived from the scores, so the calibration it produces is a"
	@echo "  demonstration, not evidence)."
	@echo ""
	@echo "  Tear down when done: make down-data (make down keeps the data for the next start)"

## up-aws: the stack reading YOUR AWS account live, read-only (AWS_PROFILE, AWS_REGION, optional AWS_ROLE_ARN)
up-aws:
	@bash scripts/up-aws.sh

## prod-init: production on ONE machine - secrets, .env, Caddy TLS, daily backups, started (DOMAIN=<name>)
prod-init:
	@bash scripts/prod-init.sh $(DOMAIN)

## prod-restore: replace the single-VM stack's database with a dump (DUMP=backups/<file>)
prod-restore:
	@bash scripts/prod-restore.sh $(DUMP)

## prod-smoke: run the single-VM recipe end to end in a scratch copy and check it (needs ports 80/443, Go)
prod-smoke:
	@bash scripts/prod-smoke.sh

## up-search: start infra plus the optional OpenSearch full-text index
up-search:
	docker compose --profile search up -d

DOWN := docker compose --profile app --profile search --profile sso down --remove-orphans

## down: stop and remove the WHOLE stack (infra + app + optional search/sso profiles, and the NATS container an older checkout ran); its data stays, for the next start
down:
	$(DOWN)

## down-data: the same, and delete the stack's data for good - the graph, and what people decided and recorded about it. Asks first
down-data:
	@echo "This deletes the stack's Docker volumes: the graph, the suppressions, the tickets,"
	@echo "the red-team verdicts, the history and the audit log. Without a backup they are gone."
	@echo "On a machine set up by make prod-init, Caddy's certificates go too. ./backups stays."
	@printf 'Type "delete" to go on: '; read -r answer; \
	  [ "$$answer" = delete ] || { echo "Nothing was deleted."; exit 1; }
	$(DOWN) --volumes

## logs: tail infra logs
logs:
	docker compose logs -f

## tidy: resolve Go module dependencies
tidy:
	cd backend && go mod tidy

## build-backend: compile the perspectivegraph binary
build-backend:
	cd backend && $(GO) build -o bin/perspectivegraph ./cmd/perspectivegraph

## run-backend: run the backend (all layers) locally, the event bus inside it with its stream in .data/nats (for a NATS of your own: NATS_URL=<url> NATS_EMBEDDED_DIR= make run-backend)
run-backend:
	cd backend && NATS_EMBEDDED_DIR="$${NATS_EMBEDDED_DIR-$(CURDIR)/.data/nats}" $(GO) run ./cmd/perspectivegraph

## test: run Go tests
test:
	cd backend && $(GO) test ./...

## test-race: run Go tests under the race detector, as CI does - slower, and it needs a C compiler (the detector is cgo; nothing it builds ships)
test-race:
	cd backend && CGO_ENABLED=1 go test -race ./...

## bench: run the analyzer scaling benchmarks - pathfinding and the risk simulation, their cost as the graph grows from 10k to 100k nodes and their parallel speedup (about a minute and a half; docs/SCALE.md)
bench:
	cd backend && $(GO) test ./internal/analyzer -run '^$$' -bench 'BenchmarkFindCriticalPaths|BenchmarkPathfindWorkers|BenchmarkRiskSimulation|BenchmarkPassGrowth' -benchmem -timeout 30m

## bench-age: measure Apache AGE as the graph grows - an event's writes, whose cost per edge must stay level as edges accumulate, an unchanged resync, and the analyzer's reads. Writes graphs of its own and drops them; about a minute. Needs Postgres+AGE (`make up`, or PERSPECTIVE_TEST_POSTGRES_DSN)
bench-age:
	cd backend && $(GO) test ./internal/graph/age -run '^$$' -bench BenchmarkAGEWrite -benchtime 1x -timeout 60m

## bench-storage: the graph-storage decision's benchmark (docs/adr/0001-graph-storage.md) - the same writes and reads against Apache AGE and against plain PostgreSQL tables, one store after the other (-p 1: side by side they would share the database). Writes graphs of its own and drops them; about two minutes. Needs Postgres+AGE (`make up`, or PERSPECTIVE_TEST_POSTGRES_DSN)
bench-storage:
	cd backend && $(GO) test -p 1 ./internal/graph/age ./internal/graph/relational -run '^$$' -bench 'Benchmark(AGE|Relational)Write' -benchtime 1x -timeout 60m

## mcp: serve the engine as MCP tools on stdio, so an AI agent can query it (point an MCP client at this command). Needs the stack up.
mcp:
	cd backend && $(GO) run ./cmd/perspectivegraph mcp --api $(or $(API),http://localhost:8080)

## reachability-lab-aws: prove the reachability claim on a REAL AWS account - two instances behind the SAME open security group, both with a public address, one routed to an internet gateway and one not. The engine reads the account, and the lab FAILS unless it calls the first exposed and not the second. Free-tier sized, no NAT gateway, tears itself down on exit. KEEP=1 leaves it up; --teardown cleans a leaked lab. Needs an AWS profile (PROFILE=, REGION=).
reachability-lab-aws:
	./scripts/reachability-lab-aws.sh

## boundary-lab-aws: prove the permission-boundary false positive stays closed, on a REAL account. Stands up two roles with the SAME privesc policy differing only in a permissions boundary, runs BOTH the engine and AWS's own evaluator over them, and FAILS unless both say that the unbounded control escalates and the bounded role does not. This is the lab that found the bug (the connector used to drop the boundary). Costs NOTHING on any account (IAM entities are free, no compute), creates no vulnerable infrastructure, and tears itself down on exit. KEEP=1 leaves it up; --teardown cleans a leaked lab. Needs an AWS profile (PROFILE=, REGION=).
boundary-lab-aws:
	./scripts/boundary-lab-aws.sh

## entrypoints-lab-aws: check the 1.29.0 entry points on a REAL account, with AWS as the referee where it gives one - ten bucket policies against GetBucketPolicyStatus, function URLs against an unauthenticated request (403 = closed), ECS services in a routed, an unrouted and an ACL-filtered subnet, an internet-facing and an internal load balancer against an HTTP request to each, API Gateway routes (open, behind a JWT authorizer, behind a policy that denies everyone outside a network) against an unauthenticated request to each, a GitHub OIDC trust pinned to one repository. The engine reads it all as a SecurityAudit-only role. FAILS on any disagreement. Costs a few cents - the two load balancers bill by the hour for the minutes the lab is up; no instance, no NAT, functions never run, buckets empty and behind RestrictPublicBuckets - and tears itself down on exit. KEEP=1 leaves it up; --teardown cleans a leaked lab. Needs an AWS profile (PROFILE=, REGION=).
entrypoints-lab-aws:
	./scripts/entrypoints-lab-aws.sh

## public-access-lab-aws: check S3 Block Public Access on a REAL account - set on a bucket, and set on the whole account - with AWS as the referee: GetBucketPolicyStatus on each policy and an anonymous request to each bucket (403 = closed). FAILS on any disagreement, and if the engine, told nothing of the account's settings, does not err toward open. Free: two empty buckets, and no stranger ever gets in. Runs only where AWS says that the account has no account-level Block Public Access; the one it sets closes every other public bucket of the account too, for the few minutes the lab is up, and is deleted on exit. CONTROL=1 also lifts the account's setting for about a minute to show the referee answering "open"; --teardown cleans a leaked lab. Needs an AWS profile (PROFILE=, REGION=).
public-access-lab-aws:
	./scripts/public-access-lab-aws.sh

## terraform-lab-aws: check the merge gate on Terraform plans on a REAL account, with AWS as the referee - five plans against one applied stack (open the instance's group, deny the port in its network ACL, delete that deny, change nothing, and open a group another configuration manages), each judged by the gate alone and with the account read as a SecurityAudit-only role, then applied and graded by a TCP connection from the internet; the instance's role against IAM's policy simulator. FAILS on any disagreement, and if the plan that reaches beyond its configuration is not unknown alone. Needs terraform. Costs a few cents - a t3.micro and its public address for about ten minutes - and tears itself down on exit; Terraform's state stays in STATE_DIR. KEEP=1 leaves it up; --teardown destroys a leaked lab. Needs an AWS profile (PROFILE=, REGION=).
terraform-lab-aws:
	./scripts/terraform-lab-aws.sh

## bench-cloudgoat: grade the attack-path engine against CloudGoat-shaped ground-truth scenarios (precision/recall). Runs in CI under `make test`; this target prints the per-scenario table. Add scenarios under backend/testdata/cloudgoat (see its README).
bench-cloudgoat:
	cd backend && $(GO) test ./internal/benchmark -run TestCloudGoatBenchmark -v

## kubehound-lab: put the Kubernetes collector to KubeHound's test cluster, with KubeHound's own expectations as the referee - its 24 attack manifests (container escapes, host mounts, RBAC escalation, role binding with the cases built to fail) on a kind cluster whose node is cordoned first, so no attack pod ever runs. Refreshes backend/testdata/kubehound/cluster.json, which `make test` grades in CI, and writes the record the dashboard's Accuracy page shows. Free and local, about two minutes. KEEP=1 leaves the cluster up. Needs docker, kind and kubectl.
kubehound-lab:
	@bash scripts/kubehound-lab.sh

## fuzz: fuzz the collector parse boundary (attacker-influenceable input) for panics/OOM. Runs every FuzzXxx briefly (FUZZTIME per target, default 20s). Deep run: cd backend && go test ./internal/ingestion/fuzz -run x -fuzz FuzzCloudnet -fuzztime 5m
fuzz:
	@cd backend && for t in FuzzCloudnet FuzzIAM FuzzK8s FuzzTrivy FuzzSemgrep FuzzFalco FuzzCustodian FuzzSupplychain FuzzSSO FuzzDataclass FuzzBuild FuzzEKS FuzzLambda FuzzAPIGateway FuzzTerraform FuzzTerraformEdge; do \
	  echo "== $$t =="; $(GO) test ./internal/ingestion/fuzz -run x -fuzz $$t -fuzztime $(or $(FUZZTIME),20s) || exit 1; \
	done

## install-frontend: install dashboard dependencies exactly as the lockfile pins them
install-frontend:
	cd frontend && npm ci

## lockfile: regenerate frontend/package-lock.json after changing package.json. Runs npm INSIDE the same Linux image the release build uses, because npm only records the transitive deps of optional platform packages for the platform it runs on - regenerating on macOS drops entries the Linux build needs and breaks `npm ci` in CI. Never run a bare `npm install` in frontend/ to add a dependency; edit package.json, then run this.
lockfile:
	image="$$(scripts/node-image.sh)" && for dir in frontend site; do \
	  docker run --rm -v "$(CURDIR)/$$dir":/app -w /app "$$image" \
	    npm install --package-lock-only --no-audit --no-fund || exit 1; \
	done
	@echo ""
	@echo "→ regenerated frontend/ and site/ package-lock.json on linux. Verify before committing:"
	@echo "    git diff --stat frontend/package-lock.json site/package-lock.json"

## sync-pins: carry the NATS pin from the chart's values.yaml, and the Keycloak pin from docker-compose.yml, to the files that pin the same image and Dependabot does not read. A Dependabot pull request for either fails CI until they match: run this on its branch.
sync-pins:
	python3 scripts/sync-pins.py

## docs-site: build the documentation site (docs.a3thinker.it) from docs/ - fails on any broken link or anchor
docs-site:
	cd site && npm ci --no-audit --no-fund && npm run build
	@echo "→ built site/dist. Preview it with: cd site && npm run preview"

## run-frontend: start the Vite dev server
run-frontend:
	cd frontend && npm run dev

## seed: feed six sample sources (context, Trivy, build provenance, Semgrep, Custodian, Falco) that correlate into ranked attack paths
seed:
	@echo "→ posting infra/identity context (cloud + runtime stand-in)"
	curl -sS -X POST http://localhost:8081/ingest/events \
		-H 'Content-Type: application/json' \
		--data-binary @backend/testdata/context.json | jq .
	@echo "→ posting Trivy report (dependency CVEs)"
	curl -sS -X POST 'http://localhost:8081/ingest/trivy?slug=acme/payments-api&pr=42&sha=deadbeef' \
		-H 'Content-Type: application/json' \
		--data-binary @backend/testdata/trivy-sample.json | jq .
	@echo "→ posting CI build provenance (image ↔ repository)"
	curl -sS -X POST 'http://localhost:8081/ingest/build' \
		-H 'Content-Type: application/json' \
		--data-binary @backend/testdata/build-sample.json | jq .
	@echo "→ posting supply-chain provenance (cosign/SLSA/SBOM; image is unsigned → policy violation)"
	curl -sS -X POST 'http://localhost:8081/ingest/supplychain' \
		-H 'Content-Type: application/json' \
		--data-binary @backend/testdata/supplychain-sample.json | jq .
	@echo "→ posting Semgrep report (SAST code weaknesses)"
	curl -sS -X POST 'http://localhost:8081/ingest/semgrep?repo=payments-api&slug=acme/payments-api&pr=42&sha=deadbeef' \
		-H 'Content-Type: application/json' \
		--data-binary @backend/testdata/semgrep-sample.json | jq .
	@echo "→ posting Cloud Custodian export (cloud infra/identity)"
	curl -sS -X POST 'http://localhost:8081/ingest/custodian' \
		-H 'Content-Type: application/json' \
		--data-binary @backend/testdata/custodian-sample.json | jq .
	@echo "→ posting Falco alerts (runtime, marks the path actively exploited)"
	curl -sS -X POST 'http://localhost:8081/ingest/falco' \
		-H 'Content-Type: application/json' \
		--data-binary @backend/testdata/falco-sample.json | jq .
	@echo "→ posting data-classification (Macie/DLP; upgrades customer-exports to an authoritative crown jewel)"
	curl -sS -X POST 'http://localhost:8081/ingest/dataclass' \
		-H 'Content-Type: application/json' \
		--data-binary @backend/testdata/dataclass-sample.json | jq .
	@echo "→ open the dashboard or query: { attackPaths { id score runtimeConfirmed nodes { name label } } }"

## seed-discovery: feed a K8s dump + cloud-network export + IAM authorization details; topology & privesc auto-discovered (no hand-stitched ids)
seed-discovery:
	@echo "→ posting Kubernetes dump (Ingress/Service/Pod/SA/RBAC → exposure topology)"
	curl -sS -X POST 'http://localhost:8081/ingest/k8s' \
		-H 'Content-Type: application/json' \
		--data-binary @backend/testdata/k8s-sample.json | jq .
	@echo "→ posting cloud-network export (security groups / VPC peering → reachability)"
	curl -sS -X POST 'http://localhost:8081/ingest/cloudnet' \
		-H 'Content-Type: application/json' \
		--data-binary @backend/testdata/cloudnet-sample.json | jq .
	@echo "→ posting IAM authorization details (get-account-authorization-details → privilege-escalation graph)"
	curl -sS -X POST 'http://localhost:8081/ingest/iam' \
		-H 'Content-Type: application/json' \
		--data-binary @backend/testdata/iam-sample.json | jq .
	@echo "→ posting SSO/IdP federation (Okta → cloud roles; no-MFA user → admin role)"
	curl -sS -X POST 'http://localhost:8081/ingest/sso' \
		-H 'Content-Type: application/json' \
		--data-binary @backend/testdata/sso-sample.json | jq .
	@echo "→ discovered paths: internet → Ingress → Pod → ServiceAccount → cluster-admin (deep RBAC: create-pods/secrets/bind too),"
	@echo "  internet → web → PII db, internet → public-deployer → CAN_ESCALATE_TO → account-admin (IAM privesc),"
	@echo "  and internet → Okta → no-MFA user → federated admin-role → account-admin (SSO federation)"

## seed-validation: record sample red-team/BAS verdicts on about 40% of the current paths (outcome correlated with the predicted score, plus a detection report on confirmed ones) so precision/recall AND the calibration panel + diagnostics (Brier/ECE, segments, detection, diagnosis) light up
seed-validation:
	@echo "→ recording SYNTHETIC red-team/BAS verdicts on part of the paths → precision/recall + calibration diagnostics"
	@# A BAS run tests some routes, not all of them, and its outcomes do not line up with the
	@# scores: a route at 90% can fail and one at 30% can work. Testing every path and
	@# confirming each one scored at 50% or more made every tested route P1 (11 of 14 on the
	@# sample data) and an order no real test produces (AUC 1.00). So: about 40% of the
	@# paths plus every one a runtime alert fired on, confirmed with probability equal to its
	@# score, and "detected" only where that alert fired. Deterministic - both draws come
	@# from a hash of the path id - so every run records the same verdicts.
	@for i in $$(seq 1 20); do \
	  rows=$$(curl -sS -X POST http://localhost:8080/graphql -H 'Content-Type: application/json' \
	    -d '{"query":"{ attackPaths{ id score runtimeConfirmed } }"}' | jq -r '.data.attackPaths[] | "\(.id)\t\(.score)\t\(.runtimeConfirmed)"'); \
	  if [ -n "$$rows" ]; then break; fi; \
	  echo "  waiting for the analyzer to surface attack paths…"; sleep 3; \
	 done; \
	if [ -z "$$rows" ]; then echo "  ✗ no attack paths yet - run 'make seed' (and give the analyzer a cycle) first"; exit 1; fi; \
	printf '%s\n' "$$rows" | while IFS="$$(printf '\t')" read -r id score live; do \
	  [ -z "$$id" ] && continue; \
	  pick=$$(printf '%s' "t:$$id" | cksum | cut -d' ' -f1); \
	  draw=$$(printf '%s' "o:$$id" | cksum | cut -d' ' -f1); \
	  if [ "$$live" != "true" ] && [ $$((pick % 100)) -ge 40 ]; then continue; fi; \
	  outcome=$$(awk -v s="$$score" -v u="$$((draw % 100))" 'BEGIN{print (u < int(s*100+0.5))?"confirmed":"refuted"}'); \
	  body="{\"pathId\":\"$$id\",\"outcome\":\"$$outcome\",\"source\":\"caldera-bas\",\"evidence\":\"atomic test run\""; \
	  if [ "$$outcome" = "confirmed" ]; then body="$$body,\"detected\":$$live"; fi; \
	  curl -sS -X POST http://localhost:8080/validations -H 'Content-Type: application/json' -d "$$body}" >/dev/null; \
	done; \
	curl -sS -X POST http://localhost:8080/validations -H 'Content-Type: application/json' \
	  -d '{"outcome":"missed","source":"red-team","route":"Okta → SaaS → data export (engine missed it)"}' >/dev/null; \
	echo "  done - the Accuracy view now shows the verdict, the evidence and a diagnosis (verdicts from an"; \
	echo "  earlier run stay recorded: start from an empty VALIDATIONS_PATH to see only these):"; \
	curl -sS http://localhost:8080/validations | jq -c '.calibration | {samples,brier,brier_recalibrated,verdict,diagnosis}'

## seed-load: generate a large synthetic graph and POST it to ingest (scale demo)
seed-load:
	cd backend && $(GO) run ./cmd/perspectivegraph genload --seeds 32 --jewels 16 --layers 8 --width 500 --fanout 4

## scale-test: characterize the analyzer at a target graph size - generate a large synthetic graph, wait for a full analyzer pass, and report graph size + per-pass timing from /metrics (METRICS_URL=<url> for a backend with METRICS_ADDR set). Tune with SEEDS/JEWELS/LAYERS/WIDTH/FANOUT; set ANALYZER_WORKERS on the backend for parallel pathfinding. Needs the stack up. See docs/SCALE.md.
scale-test:
	@bash scripts/scale-test.sh

## calibration-selftest: exercise + TEST the calibration diagnostics WITHOUT real infra. Draws verdicts from a known reality (SCENARIO=calibrated|overconfident|underconfident|correlated|low-resolution|detection|per-basis) and prints the diagnosis it should produce. Needs no stack, and leaves a running one alone. e.g. make calibration-selftest SCENARIO=correlated
calibration-selftest:
	cd backend && $(GO) run ./cmd/perspectivegraph genverdicts --local --scenario $(or $(SCENARIO),calibrated) --count $(or $(COUNT),500)

## import-verdicts: bridge a REAL red-team/BAS run into the calibration loop - map a tool-agnostic attack report (FILE=<report.json>, from the folder you are in, default the sample) onto the engine's live paths and record the verdicts. This is the on-ramp from a vulnerable target (CloudGoat via the AWS connector, a local Juice Shop, a manual pentest) to real calibration.
import-verdicts:
	cd backend && $(GO) run ./cmd/perspectivegraph importverdicts --file $(or $(abspath $(wildcard $(FILE))),$(FILE),testdata/bas-report-sample.json)
	@echo "→ precision/recall + calibration after import:"
	@curl -sS http://localhost:8080/validations | jq -c '{metrics: .metrics, calibration: (.calibration | {samples,verdict,diagnosis,detection})}'

## validate-harness: repeatable REAL-verdict loop with no circularity - bring up a genuinely-exploitable log4shell app, let the engine surface the path, EXPLOIT the live app, and take the verdict from an independent oracle (did the app make the JNDI callback?). Records confirmed/refuted with the path's server-captured predicted score -> calibration. Override TARGET_IMAGE=... to point at a patched image (harvests honest 'refuted') or another target. Needs docker + the stack up.
validate-harness:
	@bash scripts/validate-harness.sh

## chart-install: install the Helm chart on a throwaway kind cluster with the DEFAULT values - the production profile and its NetworkPolicies, with the credentials the chart generates - and wait for every pod to be Ready, then check that Apache AGE is loadable inside it, that the API and ingest refuse a caller without credentials and accept the generated ones, and that only the backend reaches NATS, and only with its password. `helm lint` and `helm template` cannot catch an image whose USER is root under runAsNonRoot - that combination made `helm install` impossible while CI stayed green. NODE_IMAGE=<kindest/node:vX> tests another Kubernetes version; DATABASE=cloudnativepg installs the CloudNativePG operator, runs the database under it and fails over the primary to check a write still lands; KEEP=1 leaves the cluster up. Needs kind + kubectl + helm + docker + curl + openssl.
chart-install:
	@bash scripts/chart-install.sh

## validate-harness-k8s: REAL-topology verdict loop - stand up a kind cluster with two misconfigured RBAC scenarios, let the k8s collector DISCOVER the paths (real scores, not modelled), then exploit each and take the verdict from the Kubernetes API server's own RBAC decision (reader=confirmed, webapp=refuted false-positive). SUFFIX=<x> makes distinct samples to accumulate; DELETE_CLUSTER=1 tears the cluster down. Needs kind + the stack up.
validate-harness-k8s:
	@bash scripts/validate-harness-k8s.sh

## validate-harness-aws: real-topology calibration on a LIVE AWS account using a CloudGoat scenario as independent ground truth. Briefly opens the scenario instance's SG to 0.0.0.0/0 so the engine sees a seed, snapshots the topology read-only, closes the window (an EXIT trap closes it on failure too; when AWS does not confirm that it is closed, the last lines say so and the exit code is 1), scores the path, and records your exploit's outcome (OUTCOME=confirmed|refuted). YOU deploy/destroy the scenario. Needs: CONFIRM=i-understand-internet-exposure, REGION, ROLE_ARN, an admin AWS_PROFILE, the stack up. See scripts/validate-harness-aws.sh.
validate-harness-aws:
	@bash scripts/validate-harness-aws.sh

## validate-aws: run the LIVE AWS connector against a REAL read-only account (describe-* only, no writes) and print what it discovered - the internet-exposed seeds vs the SG-open instances the route/NACL layer SUPPRESSED (naming why). The first-contact check for reachability precision on real data. AWS_REGION=<region> required; ROLE_ARN=<arn> assumes a cross-account read-only role; INGEST_URL=<url> also pushes into a running stack for full path scoring. Read-only grant: SecurityAudit. Needs AWS creds in the environment.
validate-aws:
	@bash scripts/validate-aws-readonly.sh

## redteam-aws: grade the engine's privilege-escalation claims against AWS's OWN policy evaluator (iam:SimulatePrincipalPolicy) - the one authority independent of the engine that produced the scores. FREE and READ-ONLY: every check is a dry run, nothing is created, and no vulnerable infrastructure is needed. Unlike the engine's own policy reader, the simulation applies service control policies and permission boundaries - so a principal the engine calls escalating but a boundary actually stops comes back DENIED, a genuine false positive found without exploiting anything. A permission that depends on a condition of the role's own policies (MFA, a source address) comes back unsettled; a refusal by the organisation's policies is marked, because AWS does not report their conditions. PRINCIPAL=<arn> settles one (comma-separated for several); default asks about the account's roles, the first 200 of them, and LIMIT=0 about all. COMPARE=1 also runs the ENGINE over the same account and exits non-zero wherever the two disagree - each disagreement is a false positive or a miss - or when a role was left out. Exits non-zero too when AWS did not answer. ROLE_ARN=<arn> assumes a read-only role first. Uses the AWS credentials of your shell, or those of PROFILE=<name>, in REGION=<region> (default eu-north-1). Needs iam:SimulatePrincipalPolicy (+ iam:ListRoles for the sweep, and the connector's read-only grant for COMPARE).
redteam-aws:
	cd backend && $(if $(PROFILE),AWS_PROFILE=$(PROFILE)) $(GO) run ./cmd/perspectivegraph redteam \
	  -region $(or $(REGION),$(AWS_REGION),eu-north-1) \
	  $(if $(PRINCIPAL),-principal $(PRINCIPAL),-roles$(if $(LIMIT), -limit $(LIMIT))) $(if $(ROLE_ARN),-role $(ROLE_ARN),) $(if $(COMPARE),-compare,)

## ingest-real: zero-cost REAL ingest - Trivy-scan a genuinely vulnerable image (IMAGE=<image>, e.g. the running vulhub log4shell image) and wire the minimal topology so the real CVE sits on an internet->sensitive-asset path (real CVSS; real KEV/EPSS with THREATINTEL=on). REPORT=<trivy.json> uses a saved report instead of running trivy. Then exploit for real and `make import-verdicts`.
ingest-real:
	cd backend && $(GO) run ./cmd/perspectivegraph ingestreal $(if $(REPORT),--report $(REPORT),--image "$(IMAGE)")
	@echo "→ give the analyzer a pass, then the real path appears under attackPaths (target the sensitive asset)."

## ingest-k8s: ingest REAL cluster topology from your current kubectl context (Ingress/Service/Pod/SA/RBAC -> exposure + privesc + escape edges). Point kubectl at a local cluster first (e.g. kind + kubernetes-goat for a vulnerable one). Then `make and-probe` to see real AND-semantics.
ingest-k8s:
	@command -v kubectl >/dev/null 2>&1 || { echo "  ✗ kubectl not found - install it and point it at a local cluster"; exit 1; }
	kubectl get ingress,service,pod,serviceaccount,role,clusterrole,rolebinding,clusterrolebinding -A -o json \
	  | curl -sS -X POST http://localhost:8081/ingest/k8s -H 'Content-Type: application/json' --data-binary @- | jq .
	@echo "→ give the analyzer a pass, then: make and-probe   (real topology -> real AND-semantics signal)"

## and-probe: #6 (Bayesian Attack Graph) DECISION tool - scans the live graph and counts how many critical-path nodes plausibly have AND semantics (a compromise needing >=2 distinct prerequisite categories) vs pure OR-reachability. Near-zero => #6 is a no-op, invest in better p(e). --all-nodes inspects the whole topology. Upper-bound heuristic; confirm with real refuted verdicts.
and-probe:
	cd backend && $(GO) run ./cmd/perspectivegraph andprobe

## clean: remove build artifacts
clean:
	rm -rf backend/bin frontend/dist frontend/node_modules
