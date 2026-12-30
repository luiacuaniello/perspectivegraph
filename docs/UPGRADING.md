# Upgrade notes

What changes for a **running deployment** when you move between versions - the settings you
have to set, the requests that start failing, the behaviour that is no longer what it was.

This file exists because the [CHANGELOG](../CHANGELOG.md) does not carry it. That file is
generated from Conventional Commit *subjects*, so it names what changed in one line and
drops the paragraph underneath explaining what an operator has to do about it. A one-line
entry is fine for a bug fix and useless for a release that refuses writes until a new
variable is set.

**Only versions that need an action appear here.** A version missing from this list is one
you can upgrade into without touching your configuration - which is most of them. Follow
the upgrade recipe in
[SUPPORT.md](../SUPPORT.md#running-this-where-change-control-applies) either way: pin by
digest, take the backup, stage it.

---

## 1.45.0

**Read these before the upgrade.** They are about records that can be lost, a backend that does not
start, and who can reach it:

- [Decisions that went with an old AGE graph](#decisions-that-went-with-an-old-age-graph)
- [Values that cannot work are refused by the chart, and named in the log](#values-that-cannot-work-are-refused-by-the-chart-and-named-in-the-log)
- [The chart: a zero, a large number and an unquoted `off` reach the backend](#the-chart-a-zero-a-large-number-and-an-unquoted-off-reach-the-backend)
- [Name the proxies in front of the backend](#name-the-proxies-in-front-of-the-backend)
- [HTTPS in the backend itself works with the dashboard and the ingress](#https-in-the-backend-itself-works-with-the-dashboard-and-the-ingress)
- [The production profile's metrics are on a port Prometheus can reach](#the-production-profiles-metrics-are-on-a-port-prometheus-can-reach)
- [Argo CD: the bundled bus needs a password of your own](#argo-cd-the-bundled-bus-needs-a-password-of-your-own)
- [Docker Compose: the backend no longer runs without its database](#docker-compose-the-backend-no-longer-runs-without-its-database)
- [A database password with a backslash, a quote or a space](#a-database-password-with-a-backslash-a-quote-or-a-space)
- [`AUDIT_RETENTION` also prunes on an instance that restarts often](#audit_retention-also-prunes-on-an-instance-that-restarts-often)
- [On EKS, the AWS connector reads the Region and the roles you set](#on-eks-the-aws-connector-reads-the-region-and-the-roles-you-set)
- [Attack paths keep their id through a rollout](#attack-paths-keep-their-id-through-a-rollout)

**What works differently after it.** These stop something you may rely on, or change what you see:

- [The chart: how an upgrade replaces the backend's pods](#the-chart-how-an-upgrade-replaces-the-backends-pods)
- [The chart: the records and the Secret stay when the release goes](#the-chart-the-records-and-the-secret-stay-when-the-release-goes)
- [The API says why it refuses a credential, and locks out guesses only](#the-api-says-why-it-refuses-a-credential-and-locks-out-guesses-only)
- [The dashboard: "Sign in with SSO" works again](#the-dashboard-sign-in-with-sso-works-again)
- [Connectors that read nothing say so](#connectors-that-read-nothing-say-so)
- [The AWS connector: it asks again which account it reads](#the-aws-connector-it-asks-again-which-account-it-reads)
- [An IAM policy whose one statement is not in a list](#an-iam-policy-whose-one-statement-is-not-in-a-list)
- [The alerts: four new ones, and four that can fire now](#the-alerts-four-new-ones-and-four-that-can-fire-now)
- [`verify-audit` fails for a log that is missing or empty](#verify-audit-fails-for-a-log-that-is-missing-or-empty)
- [The backend's JSON log has no drawings in it](#the-backends-json-log-has-no-drawings-in-it)
- [The single-VM recipe: less log, no dump for a restart, and two things to add](#the-single-vm-recipe-less-log-no-dump-for-a-restart-and-two-things-to-add)
- [Single VM: Caddy is built with OpenTelemetry 1.48.0](#single-vm-caddy-is-built-with-opentelemetry-1480)
- [`redteam` fails when it could not check, and says what it left out](#redteam-fails-when-it-could-not-check-and-says-what-it-left-out)
- [The labs: your shell's AWS profile, and an answer on what is left](#the-labs-your-shells-aws-profile-and-an-answer-on-what-is-left)
- [The calibration self-test leaves the engine's verdicts alone](#the-calibration-self-test-leaves-the-engines-verdicts-alone)
- [`awscollect` and `genload` sign what they send](#awscollect-and-genload-sign-what-they-send)

**What you send, and what the board makes of it.** Expect routes to come and go with the first reports
after the upgrade:

- [A dump sent as a whole cluster is checked](#a-dump-sent-as-a-whole-cluster-is-checked)
- [A file that a source cannot read is refused](#a-file-that-a-source-cannot-read-is-refused)
- [What was closed leaves the board at the next report](#what-was-closed-leaves-the-board-at-the-next-report)
- [A read that failed in part no longer leaves assets behind](#a-read-that-failed-in-part-no-longer-leaves-assets-behind)
- [Every container of a pod counts](#every-container-of-a-pod-counts)
- [Images: no tag means `latest`, and a digest meets a tag](#images-no-tag-means-latest-and-a-digest-meets-a-tag)
- [Large scans: send them once again](#large-scans-send-them-once-again)
- [KEV and EPSS now reach the CVEs already in the graph](#kev-and-epss-now-reach-the-cves-already-in-the-graph)
- [A Falco alert counts for 24 hours](#a-falco-alert-counts-for-24-hours)
- [Semgrep: CRITICAL, HIGH, MEDIUM and LOW count](#semgrep-critical-high-medium-and-low-count)
- [Cloud Custodian: the account, administrator roles, and what is left out](#cloud-custodian-the-account-administrator-roles-and-what-is-left-out)
- [A tag can say that a store is not sensitive](#a-tag-can-say-that-a-store-is-not-sensitive)
- [The path behind a suppressed or refuted one is listed](#the-path-behind-a-suppressed-or-refuted-one-is-listed)
- [A path that is still open is not called resolved](#a-path-that-is-still-open-is-not-called-resolved)
- [`ANALYZER_INCREMENTAL` is ignored](#analyzer_incremental-is-ignored)
- [A report outlasts an hour without the database](#a-report-outlasts-an-hour-without-the-database)
- [A full disk under the embedded bus](#a-full-disk-under-the-embedded-bus)
- [`ingestCoverage` lists the connectors](#ingestcoverage-lists-the-connectors)
- [The AWS connector without the permissions for EKS Pod Identity](#the-aws-connector-without-the-permissions-for-eks-pod-identity)
- [The AWS connector reads several accounts and functions at a time](#the-aws-connector-reads-several-accounts-and-functions-at-a-time)
- [The KEV hold-out grades by the day CISA added the CVE](#the-kev-hold-out-grades-by-the-day-cisa-added-the-cve)
- [`/ingest/events` refuses a value that can never be right](#ingestevents-refuses-a-value-that-can-never-be-right)
- [Two reports in one file are refused](#two-reports-in-one-file-are-refused)
- [Data classification: more words count, and an unknown label is refused](#data-classification-more-words-count-and-an-unknown-label-is-refused)
- [Scans of files, Semgrep reports and alerts of machines have their own names](#scans-of-files-semgrep-reports-and-alerts-of-machines-have-their-own-names)
- [Each package has its own fix for a CVE](#each-package-has-its-own-fix-for-a-cve)
- [A Python package is one, in a scan and in an SBOM](#a-python-package-is-one-in-a-scan-and-in-an-sbom)
- [Connectors: a replica that takes over reads at once](#connectors-a-replica-that-takes-over-reads-at-once)
- [The MTTR counts every repair](#the-mttr-counts-every-repair)
- [The history keeps the last 10,000 closed paths of a tenant](#the-history-keeps-the-last-10000-closed-paths-of-a-tenant)
- [A restart with the graph in memory resolves no path](#a-restart-with-the-graph-in-memory-resolves-no-path)
- [`ANALYZER_MAX_HOPS` limits the search in the database only](#analyzer_max_hops-limits-the-search-in-the-database-only)

**The dashboard, what people decide in it, and who is told:**

- [Today gives an all-clear only after a search](#today-gives-an-all-clear-only-after-a-search)
- [The dashboard says when the analysis has stopped](#the-dashboard-says-when-the-analysis-has-stopped)
- [A store that cannot be read no longer empties the dashboard](#a-store-that-cannot-be-read-no-longer-empties-the-dashboard)
- [Limited to some applications: the risk and the count of violations are your own](#limited-to-some-applications-the-risk-and-the-count-of-violations-are-your-own)
- [The list of attack paths goes past the first 100](#the-list-of-attack-paths-goes-past-the-first-100)
- [A decision stays with the path it was made on](#a-decision-stays-with-the-path-it-was-made-on)
- [Triage on a line of the list holds for 30 days](#triage-on-a-line-of-the-list-holds-for-30-days)
- [A decision that cannot be saved is refused, and changes nothing](#a-decision-that-cannot-be-saved-is-refused-and-changes-nothing)
- [Suppressions, tickets and verdicts refuse what cannot be meant](#suppressions-tickets-and-verdicts-refuse-what-cannot-be-meant)
- [Today lists the open tickets, and marks those whose path is gone](#today-lists-the-open-tickets-and-marks-those-whose-path-is-gone)
- [A ticket says whether the tracker took it](#a-ticket-says-whether-the-tracker-took-it)
- [A drift alert that was refused is sent again, and a path that opened during a restart is told](#a-drift-alert-that-was-refused-is-sent-again-and-a-path-that-opened-during-a-restart-is-told)
- [Comments and statuses on pull requests no longer hold up the analysis](#comments-and-statuses-on-pull-requests-no-longer-hold-up-the-analysis)
- [A path that starts from leaked credentials says so](#a-path-that-starts-from-leaked-credentials-says-so)
- [The reason of a likely route no longer says "on evidence"](#the-reason-of-a-likely-route-no-longer-says-on-evidence)
- [The policy violations name every asset](#the-policy-violations-name-every-asset)
- [`MITIGATES` is drawn, not walked](#mitigates-is-drawn-not-walked)
- [A name that several assets have is refused, with their ids](#a-name-that-several-assets-have-is-refused-with-their-ids)
- [`kShortestPaths` gives no priority to a route that is in no ranking](#kshortestpaths-gives-no-priority-to-a-route-that-is-in-no-ranking)

**The generated fixes.** Take the new files in place of those you applied:

- [The generated NetworkPolicy selects the pods of the workload](#the-generated-networkpolicy-selects-the-pods-of-the-workload)
- [The fix for an IAM escalation denies the actions that the engine found](#the-fix-for-an-iam-escalation-denies-the-actions-that-the-engine-found)
- [Roles of a Kubernetes cluster get a fix for the cluster](#roles-of-a-kubernetes-cluster-get-a-fix-for-the-cluster)
- [A generated fix says when it is a draft](#a-generated-fix-says-when-it-is-a-draft)
- [Generated fixes have new titles and file names](#generated-fixes-have-new-titles-and-file-names)
- [The remediation plan leaves out suppressed paths, and says what stays open](#the-remediation-plan-leaves-out-suppressed-paths-and-says-what-stays-open)
- ["Open fix PR" can be pressed again](#open-fix-pr-can-be-pressed-again)

**What you tested, and how accurate the scores are:**

- [A verdict on the asset moves no route](#a-verdict-on-the-asset-moves-no-route)
- [Precision and recall count each test once](#precision-and-recall-count-each-test-once)
- [A verdict on a route the engine does not list is counted apart](#a-verdict-on-a-route-the-engine-does-not-list-is-counted-apart)
- [A refuted finding is not filed on a route by guess](#a-refuted-finding-is-not-filed-on-a-route-by-guess)
- [A route walked part of the way is no longer shown as proven](#a-route-walked-part-of-the-way-is-no-longer-shown-as-proven)
- [The page of a commit has the priority from after the tests](#the-page-of-a-commit-has-the-priority-from-after-the-tests)
- [An outcome keeps the names of its route](#an-outcome-keeps-the-names-of-its-route)
- [The triage order is graded without runtime alerts](#the-triage-order-is-graded-without-runtime-alerts)
- [The calibration no longer blames the kind of evidence on a few outcomes](#the-calibration-no-longer-blames-the-kind-of-evidence-on-a-few-outcomes)
- [The recalibration map gives a score one value](#the-recalibration-map-gives-a-score-one-value)
- [`make validate-harness` records nothing when it could not measure](#make-validate-harness-records-nothing-when-it-could-not-measure)
- [`redteam` settles a role that may pass others to one service](#redteam-settles-a-role-that-may-pass-others-to-one-service)

**The audit log, the exports and the AI assistant:**

- [The audit log records refused changes, and AI calls that failed](#the-audit-log-records-refused-changes-and-ai-calls-that-failed)
- [More forms of a secret are masked at ingest](#more-forms-of-a-secret-are-masked-at-ingest)
- [An export is refused while nothing has been analysed](#an-export-is-refused-while-nothing-has-been-analysed)
- [A suppressed path is marked in the exports, and left out of the alerts and the assistant](#a-suppressed-path-is-marked-in-the-exports-and-left-out-of-the-alerts-and-the-assistant)
- [The OSCAL file names fewer controls, and lists the ones it looks at](#the-oscal-file-names-fewer-controls-and-lists-the-ones-it-looks-at)
- [The SIEM feed: `kev_on_path`](#the-siem-feed-kev_on_path)
- [The AI assistant: ten questions in a row, and an answer that was cut says so](#the-ai-assistant-ten-questions-in-a-row-and-an-answer-that-was-cut-says-so)

**Where the manual was wrong.** The engine is as it was:

- [Without `AUDIT_LOG_PATH` there is no audit log](#without-audit_log_path-there-is-no-audit-log)
- [`STORE_ENCRYPTION_KEY` does not encrypt the graph](#store_encryption_key-does-not-encrypt-the-graph)
- [Personal data: the audit log holds IP addresses and owners' names](#personal-data-the-audit-log-holds-ip-addresses-and-owners-names)
- [A team that triages needs the role `admin`, not `operator`](#a-team-that-triages-needs-the-role-admin-not-operator)
- [The AWS connector needs `SecurityAudit`, and reads one Region](#the-aws-connector-needs-securityaudit-and-reads-one-region)
- [Name the cluster, the account and the scope of the dumps you send](#name-the-cluster-the-account-and-the-scope-of-the-dumps-you-send)
- [The guide's step for signed images reported every image as unsigned](#the-guides-step-for-signed-images-reported-every-image-as-unsigned)
- [Restoring a database: neither recipe ended with a backend that works](#restoring-a-database-neither-recipe-ended-with-a-backend-that-works)
- [`make down` keeps the data, `make down-data` deletes it](#make-down-keeps-the-data-make-down-data-deletes-it)
- [A fix may change a default in a minor or a patch release](#a-fix-may-change-a-default-in-a-minor-or-a-patch-release)

### Decisions that went with an old AGE graph

**Affects you if** the decisions are in the database (`GOVERNANCE_BACKEND=postgres`, as in the
single-VM recipe, `values-ha.yaml` and `.env.production.example`), and you have removed an AGE graph
with `drop_graph`, as the notes for 1.43.0 and 1.19.0 on this page told you to until 1.44.1.

Those notes did not say what else goes. `drop_graph` deletes the graph's schema with every table in
it. By default the graph and the database user are both called `perspective`, and PostgreSQL then
puts the backend's own tables into that schema: triage, tickets, verdicts, history and the audit
log. The next start made them again, empty.
[The runbook](OPERATIONS.md#emptying-a-graph-and-removing-an-age-graph) has the way that keeps them.

To see it, ask the database when these tables were made, as the user the backend signs in with. On
the single-VM recipe:

```bash
docker compose exec -T postgres psql -U perspective -d perspectivegraph \
  -c 'SELECT min(applied_at) FROM schema_migrations'
```

If that is the day you removed the graph, or the first start after it, the older decisions are only
in a backup. What to do:

- Copy the last dump from before the removal to another place now. The single-VM recipe keeps the
  newest 14 and deletes the rest.
- Take the decisions out of it, and put them where the backend looks. The commands are those for the
  single-VM recipe, with the name of your dump after the `<`:

```bash
pg() { docker compose exec -T postgres "$@"; }
docker compose stop backend backup
pg createdb -U perspective before_removal </dev/null &&
  pg pg_restore -U perspective --no-owner --exit-on-error -d before_removal \
    < backups/pg-graph-20261219T030000Z.dump &&
  pg pg_dump -U perspective --table='perspective.[a-z]*' before_removal </dev/null > decisions.sql &&
  pg psql -U perspective -d perspectivegraph -v ON_ERROR_STOP=1 --single-transaction \
    -c 'CREATE SCHEMA perspective AUTHORIZATION perspective' -f - < decisions.sql &&
  pg dropdb -U perspective before_removal </dev/null && rm decisions.sql
docker compose start backend backup
docker compose restart frontend
```

- Then `docker compose exec backend /perspectivegraph verify-audit -postgres` counts the audit
  records. It needs the `STORE_ENCRYPTION_KEY` they were written with.
- What was recorded since the removal is still in the schema `public`, where the backend no longer
  looks: `SELECT * FROM public.suppressions`, and so for `tickets` and `validations`. Enter again
  what you need.
- If `psql` says that the schema `perspective` already exists, it has changed nothing: an AGE graph was
  made there again, as after the recipe of 1.19.0. Stop the backend, and move the tables that
  `\dt perspective.[a-z]*` lists out of the way, each with
  `ALTER TABLE perspective.<table> SET SCHEMA public`. Then run the `psql` command again without
  `-c 'CREATE SCHEMA …'`, start the backend, and remove what the recipe made:
  `pg dropdb -U perspective before_removal && rm decisions.sql`.
- On Kubernetes, `pg` is `kubectl exec -i` into the database's pod, and `kubectl scale` stops the
  backend. Under CloudNativePG, recover a second cluster from the backup and take the tables out of
  that one.
- For a database elsewhere, run the same tools against it as an administrator, and leave `--no-owner`
  out of the `pg_restore` line. With it the tables would belong to the administrator, and the backend
  would be refused its own. On a managed service the administrator first needs
  `GRANT perspective TO <administrator>`, with the backend's role in place of `perspective`.

### Values that cannot work are refused by the chart, and named in the log

**Affects you if** a setting has a value the backend cannot use. The usual one is a duration in days,
such as `GRAPH_TTL=7d`: the units are `s`, `m` and `h`. Another is a word it does not know, such as
`GOVERNANCE_BACKEND=postgresql`.

The backend took the default instead, and nothing said so. With `GRAPH_TTL=7d` nothing was pruned,
and with `AUDIT_RETENTION=90d` every audit record was kept. It still takes the default and starts,
but an error line now names the setting, the value, what is used instead and what to write:

```
level=ERROR msg="setting ignored: its value cannot be used" setting=GRAPH_TTL value=7d using="0 (off)" want="168h: the longest unit is h"
```

A long value, or an address, is not written out: it may be a credential that belongs in another setting.

The chart now refuses such a value: a duration without its unit, and a connector, a mode, a log level
or a webhook format that does not exist. It also refuses `secrets.create: false` without
`secrets.existingSecret`, `backend.tls.enabled` or `nats.tls.enabled` without a `secretName`, and, at
a first install, a release name too long for the names Kubernetes accepts.

What to do:

- With the chart, try the upgrade first: `helm upgrade --dry-run=server --hide-secret`, with your
  release and your values, changes nothing and stops at what the chart refuses. Where the chart is
  rendered without the cluster, `helm template --is-upgrade` does. Connectors are written in small
  letters there: `aws`, not `AWS`.
- Without the chart, look for `setting ignored` in the backend's log after the upgrade.
- Correct a value on purpose. A corrected `GRAPH_TTL` or `AUDIT_RETENTION` starts to delete what is
  older. A corrected `GOVERNANCE_BACKEND` starts on an empty store:
  [no command copies the records](manual/kubernetes.md#from-the-volume-to-the-database).
- If you create the Secret by hand under the chart's own name, put that name in
  `secrets.existingSecret`. Helm finds it in the cluster, Argo CD does not.

### The chart: a zero, a large number and an unquoted `off` reach the backend

**Affects you if** your values set `backend.authLockoutThreshold`, `backend.exfilAlertThreshold`,
`backend.analyzerMaxHops` or `backend.graphqlIntrospection`.

The chart dropped a zero: `authLockoutThreshold: 0`, which turns the lockout off, left it on at 50. A
number of a million or more arrived as `1e+06`, which the backend cannot read. YAML reads an unquoted
`off` as a boolean, and the chart dropped that too, as if nothing had been set. All of them now arrive
as you wrote them.

What to do: look at these four in your values. What had no effect until now has it from this upgrade on.

### Name the proxies in front of the backend

**Affects you if** you run the chart with an ingress, or a stack from `.env.production.example`.

Unless it is told which proxies to believe, the backend takes the address of the dashboard or of the
ingress controller for every visitor's. The lockout after wrong credentials and the rate limit go by
address, so one person's wrong tokens lock out everybody. Neither production file mentioned the setting.
Both do now, and the notes Helm prints say so when it is empty.

The chart's dashboard also passes on the address each request came from now, in `X-Forwarded-For`, as
the dashboard does under Compose. With an ingress in front, the backend finds two proxies there: the
dashboard and the ingress controller.

What to do:

- In the chart, set `backend.trustedProxyCidrs` to a range that holds both, as the cluster's pod CIDR
  usually does. One that holds only the ingress controller, as these pages used to say, counts everybody
  who comes through the dashboard as one.
- With Compose, take the line `TRUSTED_PROXY_CIDRS=172.16.0.0/12` from the new
  `.env.production.example`, and compare the range with that of your network:
  `docker network inspect <project>_default`.

### HTTPS in the backend itself works with the dashboard and the ingress

**Affects you if** you set `backend.tls.enabled` in the chart, or both `TLS_CERT_FILE` and
`TLS_KEY_FILE` with the compose files.

The dashboard and the chart's ingress went on calling the backend over plain HTTP, and it refused every
call. They now call it over HTTPS, and the dashboard checks the certificate. In the chart the backend's
paths have an Ingress of their own, `<release>-perspectivegraph-api`, because ingress-nginx takes the
protocol for a whole Ingress.

What to do:

- In the chart, the Secret named in `backend.tls.secretName` needs the authority that issued the
  certificate, under `ca.crt`. Without it the dashboard's new pod does not start. `backend.tls.caKey`
  names another key, and `""` means a public authority. The certificate has to be for
  `<release>-perspectivegraph-backend`, or for the name in `backend.tls.serverName`.
- With the compose files, set `BACKEND_TLS_NAME` to the name the certificate is for, and
  `BACKEND_CA_FILE` if no public authority issued it. An nginx configuration of your own, mounted into
  the dashboard, is left as it is.
- An ingress controller that is neither ingress-nginx nor F5 NGINX may need a setting of its own to
  call the backend over HTTPS.
- Before you turn `backend.tls.enabled` off again, or go back to an older chart, delete the second Ingress:
  `kubectl delete ingress <release>-perspectivegraph-api`. Helm would delete it last, and ingress-nginx
  refuses a path that another Ingress still has.
- [Restart the backend](OPERATIONS.md#changing-a-credential) after each renewal of the certificate: the
  dashboard refuses one that has expired.

### The production profile's metrics are on a port Prometheus can reach

**Affects you if** you install with the chart's `values-production.yaml`.

It put `/metrics` on `127.0.0.1:9090`, the pod's own loopback, where Prometheus cannot reach it. It is
now on `:9090`, a port of the pod called `metrics`. Neither the Service nor the ingress has that port,
but every pod in the cluster can read it, and some of the series carry the names of your tenants.

What to do:

- To say who may read it, set `networkPolicy.backendFrom`: name the namespaces of your Prometheus and of
  your ingress controller.
- To have it scraped, create the `PodMonitor` from [`deploy/observability`](../deploy/observability).
- To keep it as it was, set `backend.metricsAddr: "127.0.0.1:9090"`.

### Argo CD: the bundled bus needs a password of your own

**Affects you if** Argo CD renders the chart, the chart's own NATS is on, and you set neither
`nats.auth.password` nor `nats.auth.existingSecret`. The example in the runbook set neither.

The chart keeps the password it generated by reading it back from the cluster. Argo CD renders with
`helm template`, which cannot, so every render draws a new one. The running bus keeps the password it
started with. A backend pod that starts later, as in an upgrade, has the new one, is refused by the bus,
and does not come up.

What to do: create a Secret with one key, `NATS_PASSWORD`, and name it in `nats.auth.existingSecret`,
as [the example](OPERATIONS.md#9-continuous-delivery-argo-cd-flux) does now. At the next sync NATS and
the backend restart once, because the Secret they read has another name.

### Docker Compose: the backend no longer runs without its database

**Affects you if** you run the stack with Docker Compose and `PG_ENV` is not `production`, as with
`make demo`, `make up-full` or `make up-aws`.

A backend that started before its database kept an empty graph in memory until somebody restarted
it, and with `PG_ENV=demo` it answered that it was healthy. Any reboot could bring that about,
because Docker then starts both at once. `docker-compose.yml` now sets `GRAPH_STRICT=true`: the
backend stops, with the reason in its log, and Docker starts it again until the database answers.

What to do:

- If your `.env` is a copy of `.env.example`, it says `GRAPH_STRICT=false`, and that wins. Empty the
  line: `GRAPH_STRICT=`.
- If the backend starts again and again after the upgrade, it cannot open its database, and until
  now the graph was in memory. `docker compose logs backend` has the reason. One is a
  `POSTGRES_PASSWORD` changed after the first start: the database keeps the first one.
- To run without a database on purpose, set `GRAPH_STRICT=false`.

### A database password with a backslash, a quote or a space

**Affects you if** you name the database with the `POSTGRES_*` settings, and escaped a value by hand
to make the connection work: `pa\\ss` for the password `pa\ss`, or `'two words'` with the quotes as
part of the value.

A backslash or a space in one of these values, or a quote at its start, broke the connection. Each
value now reaches the database exactly as it is set, a blank at its start or its end included. Only a
line end behind it is dropped, which a Secret made from a file often has.

What to do: set the value itself, without your own escaping, or the database refuses it. Quotes that
your shell or Docker Compose takes off are no part of the value: leave them. `POSTGRES_DSN` is used
as you write it, as before.

### `AUDIT_RETENTION` also prunes on an instance that restarts often

**Affects you if** `AUDIT_RETENTION` (`auditRetention`) is set, with `GOVERNANCE_BACKEND=postgres`, and
the backend seldom runs for a whole day without a restart.

The first prune came only after a sixth of the window, at most a day, without a restart. An instance
that is restarted every day never got there and kept everything. The first prune now comes a few
minutes after the start.

What to do: records older than the window go within minutes of the first start after the upgrade. If
you still need them, take a backup of the database before it, or set a longer window.

### On EKS, the AWS connector reads the Region and the roles you set

**Affects you if** the AWS connector runs in `sdk` mode, and either the backend is on EKS with an
IAM role bound to its service account, by EKS Pod Identity or by IRSA, or the roles you gave the
connector include the one the engine itself runs with.

EKS adds variables of its own to a pod whose service account has a role: `AWS_REGION`, the
cluster's Region, and, with IRSA, `AWS_ROLE_ARN`, the pod's role. They took the place of the values
the chart passes in its ConfigMap. So the connector read the cluster's Region, whatever
`connectors.aws.region` said. With IRSA it also ignored `connectors.aws.roleArn` and tried to assume
the pod's own role. AWS refuses that unless the role's trust policy names the role itself, so the
connector read nothing. With EKS Pod Identity, on ECS and on EC2, the same happened to the engine's
own account when its role was among those you gave.

The connector now reads the Region you set, and a role that the engine runs with is used as it is.
The chart passes `connectors.aws.roleArn` in a variable that only the engine reads,
`AWS_CONNECTOR_ROLE_ARN`, which wins over `AWS_ROLE_ARN`.

What to do:

- If `connectors.aws.region` names a Region other than the cluster's, the connector reads that one
  from now on. To keep reading the cluster's, remove the setting. What the connector read in the
  cluster's Region stays in the graph: `GRAPH_TTL` (off by default) prunes it, or start from an
  empty graph.
- With IRSA, check `connectors.aws.roleArn`, which now takes effect. If it is empty, the connector
  reads the pod's own account.
- If you name roles, only their accounts are read. To have the engine's own account read too, add the
  engine's own role, if it may read there. With EKS Pod Identity, on ECS and on EC2 this works from
  now on.
- If you write your own manifests, set `AWS_REGION` in the container's `env`, not in a ConfigMap
  read with `envFrom`: EKS's value replaces the second, not the first. Put the roles in
  `AWS_CONNECTOR_ROLE_ARN`, and leave `AWS_ROLE_ARN` out of `env`: with it there, IRSA gives the pod
  no role.
- With EKS Pod Identity and roles in other accounts, deploy `deploy/aws` again in every account: its
  roles now allow `sts:TagSession` too. EKS Pod Identity tags the backend's session, AWS passes the
  tags on to every role it assumes, and a role that does not allow them can refuse it. With roles
  of your own, allow `sts:TagSession` in them, or turn the tags off in the association:
  `--disable-session-tags` of `aws eks update-pod-identity-association`.

### Attack paths keep their id through a rollout

**Affects you if** you send Kubernetes data, or AWS network data with Auto Scaling groups.

A rollout, a restart or a node drain gave the paths through a pod a new id: their suppression, ticket
and test results no longer applied, and their age began again. An id now names the workload that runs
the pod (its Deployment, StatefulSet, DaemonSet or CronJob) and, for an EC2 instance, its Auto Scaling
group. Paths that differ only in the replica are one path, so there can be fewer critical paths.

These ids change one last time, when the first dump or connector run after the upgrade arrives. One
alert can name the paths as resolved and as new, their age begins again, and the MTTR counts the old
ids as resolved. All other paths keep their ids. Where two paths between the same two assets are
equally likely, the one listed can be the other one after the upgrade.

What to do: before the upgrade, save which path each id stands for, as a suppression keeps the id
only (`$API` is the address of the backend; add your `Authorization` header if it needs a token):

```bash
curl -s "$API/graphql" -H 'Content-Type: application/json' \
  -d '{"query":"{ attackPaths { id nodes { name } } }"}' > paths.json
```

`GET /suppressions`, `/tickets` and `/validations` still list what was decided on the old ids. Record
on the new ids what still holds.

### The chart: how an upgrade replaces the backend's pods

**Affects you if** you install with the Helm chart.

The backend reads its settings when it starts. `helm upgrade` with a changed value left the running pod
alone, and nothing said so: a token taken out of `auth.apiTokens` went on working until the pod was
replaced for another reason. The upgrade now replaces it.

- With `persistence.enabled`, as in `values-production.yaml`, the old pod stops before the new one
  starts, because the files on the volume take one writer. For that moment neither the dashboard nor
  `/ingest` gets an answer.
- With several replicas, as in `values-ha.yaml`, an upgrade takes a pod away first, so there is one fewer
  while it runs. It used to add one first, which had no place where every node had its replica already,
  and the upgrade never ended.

What to do:

- If you installed with Helm 4, and `persistence.enabled` or `crypto.sealExisting` is on, the first upgrade
  may stop. It changes nothing and prints a command: run that, and upgrade again. Kubernetes had filled in
  the settings of a rolling update by itself, Helm 4 cannot take them out, and with them there Kubernetes
  does not let the old pod stop first. Argo CD with server-side apply does not print the command: it is in
  [the manual](manual/kubernetes.md#changing-a-value-later).
- After a change in a Secret of your own (`secrets.existingSecret`, `nats.auth.existingSecret`), restart
  the pods yourself: the chart cannot see what is in it. Where the chart is rendered without the cluster,
  as Argo CD does, that goes for every credential.
  [The manual](manual/kubernetes.md#changing-a-value-later) has the command.
- With `persistence.enabled`, send a report again that got no answer while an upgrade ran.
- Before Kubernetes 1.25, take the line `nodeTaintsPolicy: Honor` out of `values-ha.yaml`.

### The chart: the records and the Secret stay when the release goes

**Affects you if** you install with the Helm chart, and you uninstall it, turn `persistence.enabled`
off, move to `governanceBackend: postgres`, or move to a Secret of your own.

Turning `persistence.enabled` off, as `values-ha.yaml` does, deleted the volume with the triage
decisions, the tickets, the history and the audit log. `helm uninstall` deleted it too, and with it
the chart's Secret. If the chart had generated what is in it, the key to the encrypted stores was gone,
and so was the password of the bundled database, whose own volume stays. The chart now keeps the volume
and the Secret, and an install under the same name takes them back.

What to do:

- Before you move to `governanceBackend: postgres`, read
  [what does not come along](manual/kubernetes.md#from-the-volume-to-the-database): no command copies
  the records from the files to the database.
- The Secret holds live credentials: delete it when nothing reads it any more.
  [The manual](manual/kubernetes.md#uninstalling) has the commands, for after an uninstall and for after
  a move to `secrets.existingSecret`.
- With Argo CD, or any tool that renders the chart without the cluster, sync this version once before
  you turn `persistence.enabled` off or move to a Secret of your own. That sync puts the mark on the
  claim and on the chart's Secret which keeps them.

### The API says why it refuses a credential, and locks out guesses only

**Affects you if** people sign in through an identity provider, you raised or lowered
`AUTH_LOCKOUT_THRESHOLD`, or something of yours reads the API's 401.

Every refusal was a 401, and every token the engine did not accept counted toward the lockout, which
goes by address, even the same one sent again. So one dashboard left open with an expired token
locked out everybody behind the same proxy: within about two minutes at the default threshold of 50,
within half a minute at the single-VM recipe's 10. When the identity provider did not answer once its
keys were an hour old, everybody was refused, and counted, until it did.

- What counts now is the number of different wrong credentials from one address: the same one sent
  again counts once. One that has expired does not count, nor one that cannot be checked, nor a genuine
  one whose time has not come, because the engine's clock is behind.
- An account that is signed in but has no role gets 403, and so does a token that names no tenant
  where there are several. While the provider's signing keys cannot be fetched, a token gets 503 with
  a `Retry-After`. The rest stays 401.
- The answer carries the reason, in `errors[0].extensions.code`:
  [the list](manual/security.md#multi-tenant-isolation--sso-login).
- Keys the provider published stay good for 24 hours while it does not answer with a list of keys, as
  long as the backend is not restarted; it was one hour. One it withdraws still goes within the hour,
  as long as it answers.
- A token's dates allow for 30 seconds between the provider's clock and the engine's.

What to do:

- If you raised the threshold because offices were locked out, set it back.
- A script or a gateway of yours that knows a refused user by the 401 has to take a 403 that carries a
  code too. A 403 without one is what it was: that role, or a visitor, may not do that.
- `perspectivegraph_auth_denied_total` has four more reasons, `expired_credential`, `early_credential`,
  `no_tenant` and `unverified_credential`; they were counted as `invalid_credential`. The shipped alert
  on refused credentials leaves them out. The one on 5xx answers counts the 503s, so it can fire while
  only the identity provider is down. `write_forbidden` counts refused changes only: every page a viewer
  opened used to add one. In the audit log, `auth.deny` now has a `reason`, and its `subject` is who
  asked when the identity provider signed the token; it was always `unknown`. The engine's log says why
  somebody who signed in has no role.
- To stop trusting a stolen signing key at once, withdraw it at the provider and restart the backend.
  Everybody still signed in with that key then counts as one wrong credential, so where many share an
  address, raise `AUTH_LOCKOUT_THRESHOLD` for that restart.

### The dashboard: "Sign in with SSO" works again

**Affects you if** the dashboard offers "Sign in with SSO".

With `OIDC_TOKEN_URL` (`auth.oidc.tokenUrl`) set, such a sign-in ends with a request from the page to
that address. Since 1.5.1 the dashboard's Content-Security-Policy has allowed the page to call its own
server only, so the browser blocked the request, and every sign-in stopped at its last step. A pasted
token worked. The policy now allows that one address as well.

What to do:

- With the compose files or the chart, nothing for the policy: the dashboard's container gets the
  address too. It does not start, and the chart does not render, on one a policy cannot name, such as
  an IPv6 address.
- If you mounted an nginx config of your own to get SSO working, its policy is left as it is. Remove
  the config, or check that its `connect-src` still allows the address: the container's log says so
  when it does not name it.
- If you run the dashboard's image another way, set `OIDC_TOKEN_URL` on it too. If another web server
  of yours serves the page, add the address to the `connect-src` of its policy.
- The identity provider must accept requests from the dashboard's origin, and issue an access token
  the engine can check. The sign-in screen says so if it does not, and
  [the manual](manual/security.md#multi-tenant-isolation--sso-login) has the settings for Entra,
  Keycloak, Auth0 and Okta.
- A sign-in has to start from the dashboard. An address that brings a token or a code this tab did not
  ask for is refused; a token in the address used to be taken from anybody.

A session still lasts as long as its token, but its end now shows: the sign-in screen comes back and
says why, and signing in returns to the same page. The dashboard used to report "backend unreachable"
and go on asking. The two exports work behind a sign-in too: they were plain links, which carry no
credential.

### Connectors that read nothing say so

**Affects you if** `CONNECTORS_ENABLED` (`connectors.enabled`) is set.

A connector that could not start, or a name that is no connector, was left out after one line in the
log: `GET /connectors` did not list it, and no alert could fire. And the AWS and Azure connectors in
their default mode, `fixtures`, reported a success at every run while they had no files to read. Both
are errors now, in `GET /connectors`, in `perspectivegraph_connector_runs_total` and in the alert
`PerspectiveGraphConnectorFailing`. Capitals in `CONNECTORS_ENABLED` no longer matter: `AWS` used to
be unknown, and now that connector runs.

What to do: look at `GET /connectors` after the upgrade. If the AWS connector says
`nothing is read: AWS_CONNECTOR_MODE is fixtures`, set `AWS_CONNECTOR_MODE=sdk`
(`connectors.aws.mode`) to have the account read, or take `aws` out of the list.

### The AWS connector: it asks again which account it reads

**Affects you if** the AWS connector runs in `sdk` mode, or the merge gate with `aws-region`, and
AWS STS does not always answer it, or never does.

The connector asks STS which account it reads. It asked only once, at its first run. When that
failed, it filed the account's instances, VPCs and APIs without the account id until the engine was
restarted: a second copy of the ones it had read before, or that another source reports. What was
deleted or repaired in AWS stayed in the graph, and `GET /connectors` said that all was well.

It now asks until AWS answers: once more in the same run, then in every run after it. A run that
ends without an answer publishes what it read and reports an error: `lastError` in
`GET /connectors` says `AWS did not say which account this is`, and the run counts as `error` in
`perspectivegraph_connector_runs_total`. The merge gate with `aws-region` says it too: a run that
finds no route is then `unknown`, which fails the build unless `allow-unknown` is set.

What to do:

- Nothing, if no run ends in that error, and no log of an earlier version says
  `could not determine the account id` (once, at its first run; the log goes with its container).
  The graph tells too: in `{ graph { nodes { label name account } } }`, a `VirtualMachine`, a `VPC`
  or an `API` with no `account` was filed by such a run, or comes from another source.
- If every run ends in it, the engine, or the gate's job, reaches the other AWS services but not
  STS, or not within ten seconds. Let it reach `sts.<region>.amazonaws.com`, for the Region it
  reads.
- What such a run of the engine filed stays in the graph even once it is deleted or repaired in AWS,
  and its instances, VPCs and APIs stay beside the copies with the id. `GRAPH_TTL` (off by default)
  prunes them. Or start from an empty graph. A run of the gate keeps nothing.
- A route through the copy with the account id and the same route through the copy without it have
  different ids: suppressions and tickets recorded on the second do not carry over to the first.
  Triage those routes again.

### An IAM policy whose one statement is not in a list

**Affects you if** the account the engine reads, an IAM dump you send it, or a Terraform plan you
gate has a policy written with `"Statement": { … }` in place of `"Statement": [ … ]`.

IAM accepts a single statement without the list and gives it back as it was written. The engine did
not accept that form: one such policy made it drop all the IAM data that came with it - every user,
role, group and permission of the account - and made the merge gate stop on the whole plan. The
error was `decode get-account-authorization-details: json: cannot unmarshal object`, in `lastError`
of `GET /connectors`, in the answer to a dump, or in the gate's output. The two forms are now read
alike.

What to do: nothing for the connector and the gate. If you have seen that error, the account's
identities and the routes through them appear at the next run, and the gate gives those plans a
verdict. A dump refused with it was not kept: send it again.

### The alerts: four new ones, and four that can fire now

**Affects you if** you loaded `prometheus-alerts.yaml` or imported `grafana-dashboard.json`, from
`deploy/observability`.

Four rules are new: `PerspectiveGraphDown` (no backend answers a scrape),
`PerspectiveGraphRunsInMemory` (a backend runs without its database), `PerspectiveGraphIngestRefused`
(a report was refused) and `PerspectiveGraphPendingEdgesStay` (edges have waited a day for an asset).

Four could not fire when they should have:

- `PerspectiveGraphConnectorFailing` looked back 15 minutes and waited 15, which is how often a connector
  runs by default. Between two failed runs the count went back to zero for a moment, so it never fired for
  a connector that failed at every run. Both times are 30 minutes now.
- `PerspectiveGraphDeadLettering` waited for a second report to be lost within minutes of the first, and
  watched each replica by itself. It adds the replicas up now, and fires at the first one.
- `PerspectiveGraphAnalyzerPassSlow` asks for more than 60 seconds, and the backend measured up to 10. It
  now measures up to ten minutes. The rule is as it was.
- `PerspectiveGraphAnalyzerStalled` now sees a tenant whose every pass failed since the start. The rule is
  as it was here too.

What to do:

- Load the new `prometheus-alerts.yaml`, after the backend is upgraded, and import the dashboard again: its
  panel on connector runs looks back 30 minutes now too. Leave `PerspectiveGraphRunsInMemory` out for a demo
  that has no database on purpose.
- If your `CONNECTOR_INTERVAL` is longer than 15 minutes, set `[30m]` and `for: 30m` in the rule for failing
  connectors to twice your interval, and `[30m]` in the panel.
- If `PerspectiveGraphDown` fires and the backend runs, Prometheus does not scrape it: set that up.
- If `PerspectiveGraphIngestRefused` fires, the backend's log has a line for each report,
  `ingest: report not accepted`, with its source, the sender's address and the reason. A sender that still
  signs with an old secret is one. With `this signature was already used` nothing is missing.
- If the alert on slow passes fires, [SCALE.md](SCALE.md) says what to change. The passes are as fast as they
  were before.

### `verify-audit` fails for a log that is missing or empty

**Affects you if** you run `perspectivegraph verify-audit`, by hand or on a schedule.

For a file that does not exist, or has no record in it, the command said
`audit chain OK: 0 records verified` and ended with status 0. So a deleted log passed, and so did a
mistyped path. It now fails, with status 1, and so does `verify-audit -postgres` on a database without
records. It also reads `STORE_ENCRYPTION_KEY_FILE`, as the backend does. When the key is missing for a
sealed log, or the connection breaks halfway, it says that the log could not be checked. It said
`INVALID`, as for a log that somebody has altered.

What to do:

- If your check has always said `0 records verified`, it has never looked at your log: correct the path.
  It is the one in `AUDIT_LOG_PATH`: in the chart `/data/audit.log`, on the backend's volume. The manual
  named another.
- With `GOVERNANCE_BACKEND=postgres`, as in the single-VM recipe and `.env.production.example`, the log is
  in the database, and the command is `verify-audit -postgres`.
- A check that runs before the first record is written fails until there is one.

### The backend's JSON log has no drawings in it

**Affects you if** the backend logs with `LOG_FORMAT=json`, as in the single-VM recipe, and something
of yours reads the drawing of a critical route in that log.

Under each `critical attack path detected` line the backend drew the route in plain text, whatever
the format, so a JSON log was full of lines that are not JSON. The drawing is now there with
`LOG_FORMAT=text` only, and not at `LOG_LEVEL=error`.

What to do: read the JSON line: it has the route's `id`, `score`, `source`, `target` and `hops`. The
API has the whole route, under `attackPaths`.

### The single-VM recipe: less log, no dump for a restart, and two things to add

**Affects you if** you run the stack that `make prod-init` sets up.

Docker kept everything a container logged, on the disk of the database. The recipe now keeps at most
50 MB for each container, with Docker's `json-file` driver. And the `backup` container took a dump at
every restart, each one pushing an older dump out of the 14 that are kept. It now takes one when the
newest is a day old, and tries a failed one again after a few minutes.

The page left out two things. The settings you added - connectors, AWS roles, SSO, the repository
allowlist, retention - are in `.env`, not in `./secrets`: a machine rebuilt without it shows the restored
graph, with the connectors and SSO off. And a cluster or an account you stop sending stays in the graph,
with its routes, as long as `GRAPH_TTL` is not set, which it is not by default.

What to do:

- Keep a copy of `.env` with that of `./secrets`.
- Add `GRAPH_TTL=168h` to it, or more than the longest time between two reports of one source, and run
  `docker compose up -d`.
- If this machine's Docker uses another log driver, set in `/etc/docker/daemon.json`, the recipe's
  containers no longer use it. To keep it, give the services your own `logging:` in a compose file of
  yours, and add that file at the end of `COMPOSE_FILE` in `.env`.
- For a dump at a moment of your choice, run `docker compose run --rm backup once`.

### Single VM: Caddy is built with OpenTelemetry 1.48.0

**Affects you if** you run the single-VM recipe (`make prod-init`). Nothing else contains Caddy:
neither the Helm chart nor the other compose files use it.

The recipe's Caddy held OpenTelemetry's exporters in versions that three advisories name:
GHSA-49pp-h3pg-v763 (CVE-2026-162188, a request with broken text in a header loses the traces of other
requests), GHSA-fjhj-hvgg-j937 (CVE-2026-162186, an answer of the collector stops an export for good) and
GHSA-g3pw-h497-xqr9 (CVE-2026-162195, a malformed header setting is logged with its credentials). Caddy
uses the exporters for its `tracing` directive and for metrics sent by OTLP. The recipe's Caddyfile has
neither, so none of the three is reached; the bump keeps the image clear of them all the same.

What to do: upgrade as [the recipe describes](manual/single-vm.md#upgrade). `make prod-init` rebuilds
Caddy's image; `docker compose up -d` on its own keeps the old one running. To see what the running Caddy
was built with:

```bash
docker compose exec caddy caddy build-info | grep exporters/otlp
```

The lines name `v1.48.0`, and `v0.24.0` for `otlplog`, once the upgrade is done.

### `redteam` fails when it could not check, and says what it left out

**Affects you if** a job runs `perspectivegraph redteam` or `make redteam-aws`, or a script reads what
they print.

`-roles` asked about the first 200 roles without a word on the others, and a run in which AWS refused
every question ended like a clean one, with exit code 0. The command now says how many roles it asked
about, and lists under the totals what the answers leave out. The exit code is 1 when AWS did not answer
for a principal, or nothing was settled; with `-compare`, also when `-limit` left roles out, or the
engine read none of them. The table is as it was.

What to do:

- If a job with `-compare` fails on an account with more than 200 roles, add `-limit 0`, which asks about
  all of them (`LIMIT=0` for `make redteam-aws`).
- If AWS did not answer, the last lines say why. The credentials need `iam:SimulatePrincipalPolicy`,
  `iam:ListRoles` for `-roles`, and the AWS connector's read-only permissions for `-compare`.
- Take `-resource` out of a command with `-compare`: it was ignored there, and is refused now.

### The labs: your shell's AWS profile, and an answer on what is left

**Affects you if** you run `make redteam-aws`, `make validate-harness`, `make validate-harness-aws`, or one
of the labs that build something on an AWS account: `boundary-lab-aws`, `reachability-lab-aws`,
`entrypoints-lab-aws`, `public-access-lab-aws` and `terraform-lab-aws`.

- Without `PROFILE=<name>` they used an AWS profile called `pg-admin`, whatever your shell was set to.
  `make redteam-aws` now uses the credentials of your shell. The labs use the profile in `AWS_PROFILE`, and
  `pg-admin` only when that is not set.
- They said that everything was removed, or the instance closed to the internet, also when AWS had refused
  it. They now ask AWS. When something is left, or AWS does not say, the last lines name it, with the command
  to run, and the exit code is 1. `make reachability-lab-aws`, which left two instances running until a second
  command, now checks the engine's answer and tears itself down.
- `make public-access-lab-aws` sets Block Public Access on the whole account and deletes it at the end, so it
  runs only where the account has none. It took a refused question for "none", and could then replace your
  setting and delete it. It now stops unless AWS says that there is none.
- `make validate-harness` publishes its app, which is built to be broken into, on `127.0.0.1` only. Anybody
  on the same network could reach it while the harness ran.

What to do:

- Check which account your `AWS_PROFILE` is for before you run a lab, because a lab creates things in it and
  deletes them at the end. If you relied on `pg-admin`, set `PROFILE=pg-admin`.
- If you have run `make public-access-lab-aws`, look whether the account still has the setting you want, with
  the same profile:

  ```bash
  aws s3control get-public-access-block \
    --account-id "$(aws sts get-caller-identity --query Account --output text)"
  ```

- Run the teardown of the other labs you have used once more, with the same `PROFILE` and `REGION`. It says
  whether something is left:

  ```bash
  ./scripts/boundary-lab-aws.sh --teardown
  ./scripts/reachability-lab-aws.sh --teardown
  ./scripts/entrypoints-lab-aws.sh --teardown
  ./scripts/terraform-lab-aws.sh --teardown
  ```

- After `make validate-harness-aws`, if the scenario is still up, check that no rule of its security group
  lets `0.0.0.0/0` in on port 22.
- If something on another machine uses the app of `make validate-harness`, run it on the same one.

### The calibration self-test leaves the engine's verdicts alone

**Affects you if** you ran `make calibration-selftest`, or use `perspectivegraph genverdicts`.

`make calibration-selftest` deleted every verdict of the engine on `localhost:8080`, a red team's
included, and left 500 made-up ones, which count in its accuracy report. It now grades them in a process
of its own and asks no engine (`genverdicts -local`). Without `-local`, `genverdicts` still posts to an
engine, but not beside verdicts that came from anywhere else, and `-reset` deletes only what the command
itself posted.

What to do:

- Count the made-up verdicts of your engine, and delete them if there are any. The last command deletes no
  others. Where the API needs a token, send an admin's with the first, and set `API_TOKEN` for the last:

  ```bash
  export API_URL=http://localhost:8080
  curl -s "$API_URL/validations" |
    jq '[.validations[]?.source | select(startswith("genverdicts/"))] | length'
  perspectivegraph genverdicts -api "$API_URL" -reset -count 0
  ```

- Verdicts of your own that the self-test deleted do not come back: record them again, or restore a
  backup.
- To delete every verdict of an engine, use `-reset-all` in place of `-reset`.

### `awscollect` and `genload` sign what they send

**Affects you if** you use `awscollect -ingest`, `make validate-aws` with `INGEST_URL`, `genload`,
`make seed-load` or `make scale-test`.

They could only send a bearer token, which the ingestion endpoint does not read, so an engine with signed
ingest refused them. They now sign with `INGEST_HMAC_SECRET`, or with the secret in the file
`INGEST_HMAC_SECRET_FILE` names, as `perspectivegraph ingest` does. `-token` is still accepted, and does
nothing.

What to do: have the engine's ingest secret in the environment of the command. `genload`,
`make seed-load` and `make scale-test` fill the graph with made-up assets, and signed ingest no longer
keeps them out: do not run them where the environment has the secret of an engine you rely on.

### A dump sent as a whole cluster is checked

**Affects you if** you send a cluster with `-snapshot cluster:<name>` (or `?snapshot=`), as the
manual's cron line does.

When kubectl may not read a kind, or gets no answer, it writes what it has, or an empty list, and
ends with an error. The pipe in the manual's line hid that error, and the engine took the rest for
the whole cluster: what was missing left the graph, and its routes with it. An empty dump is now
refused with a 400. A dump without any pod, service, service account, role or binding adds what it
holds and removes nothing: the answer says so in `incomplete`, and `perspectivegraph ingest` ends
with an error that names what is missing.

What to do:

- Change the job to [the new line](manual/connect-your-own.md#on-one-machine): kubectl writes a
  file, and the file is sent only if kubectl succeeded. Do not leave this to the engine: it knows
  only the kinds that every cluster has, so it does not notice that the Ingresses are missing.
- If your command does not name one of those kinds, add it. Until then your dumps remove nothing
  from the graph, not even a pod that was deleted.
- See that somebody gets to know when the job ends with an error.

### A file that a source cannot read is refused

**Affects you if** you send files to `apigateway`, `cloudnet`, `custodian`, `eks`, `falco`, `iam`,
`k8s`, `lambda` or `semgrep`, or give one of them to the merge gate.

These sources took any JSON object, also one with none of the fields they read: a SARIF file as a
Semgrep report, `aws iam list-roles`, a proxy's error. The answer was 202, nothing of the file was
stored, and if it counted as a complete snapshot, it removed what the source had said before. Such a
file now gets a 400 that names the fields the source reads. So do an empty file sent to `k8s`, and a
network bundle that holds the reservations of `aws ec2 describe-instances` in place of its instances.

A Trivy scan that did not look for vulnerabilities (`--scanners secret`) and a Semgrep report that
scanned no file are taken as before, but no longer remove what an earlier scan found.

What to do: if a job starts to end with this error, send what
[the source's section](manual/onboarding.md#2-per-source-snippets) asks for. For Semgrep that is the
output of `--json`. A single Kubernetes object, such as the `aws-auth` map, goes into the `items` of
the cluster's dump.

### What was closed leaves the board at the next report

**Affects you if** you send dumps of a cluster or of IAM, Cloud Custodian exports, SSO, supply-chain
or data-classification reports, or run the AWS or the Kubernetes connector.

These sources said only what was true: open to the internet, an administrator, a sensitive class.
When it no longer was, they said nothing, so the asset kept the mark and its routes stayed open
after the fix. They now say yes or no each time, and a source takes back only what it said itself:
with a no, or with a complete snapshot that names the asset and says nothing of it. The mark of a
sensitivity tag still stays when the tag is removed.

What to do:

- Expect routes to close when each source reports again: they were closed already, and still shown.
  After a rolling update, let each source report once more when the last old replica has stopped.
- With `SEED_IAM_USERS` off again, IAM users stop being starting points at the next IAM report.
- If you take marks back by hand, with `false` on `/ingest/events`, send the `source` that set them,
  and for `crown_jewel` also the `crown_jewel_basis` of the asset (`crownJewelBasis` in the API). A
  `false` from another source changes nothing now.
- Who set the marks that are there before the upgrade is not known, so the first no of any source
  ends them. Send those you set by hand once more after the upgrade, with your own `source`.
- If a source sends an asset in several reports, let each one repeat all it says of the asset
  ([the manual](manual/running.md#operating-it-freshness-backup--dr)).
- Send the repository and the number of the pull request with the commit (`&slug=` and `&pr=` on a
  report, `repo_slug` and `pr_number` on an event). What a pull request opens is kept by them now, and
  holds until its own next report says otherwise. The pull requests of one repository that send no
  number share one answer, and the last one counts, as before.
- The merge gate's default rule judges a change as if it were merged: a route that it closes no longer
  counts against it.

### A read that failed in part no longer leaves assets behind

**Affects you if** you run the AWS or the Kubernetes connector, or send Semgrep scans.

A connector's read in which one call failed, or a Semgrep scan with errors, adds what it found and
retracts nothing. What it found was then kept for good: later complete reads did not take it away
when it was gone. They do now. The same goes for the last function, API or EKS cluster of a Region:
once it was deleted, the connector sent nothing, and it stayed.

What to do:

- Nothing for what is read from now on. Functions, APIs and clusters that are gone leave the graph at
  the first complete read.
- What such a read put in the graph before the upgrade stays there: `GRAPH_TTL` (off by default)
  prunes it. Or start from an empty graph.

### Every container of a pod counts

**Affects you if** you send dumps of a cluster, or use the Kubernetes connector, and some pods have
more than one container.

Only the image of a pod's first container was read, and a service mesh often puts its proxy there. A
pod is now joined to the image of every container that keeps running: sidecars and debug containers
too, but not an init container that ends before the others start.

What to do:

- Expect new routes at the next dump, through the CVEs of those images. A merge gate can block on
  them.
- Scan the images of your sidecars too: only a scanned image has CVEs on the board.

### Images: no tag means `latest`, and a digest meets a tag

**Affects you if** a workload or a scan names an image without a tag or by its digest, or two of your
registries hold different builds under one name and tag.

`nginx` and `nginx:latest` were two images on the board, and so were `web:1.4@sha256:…`, `web:1.4`
and `web@sha256:…`: the CVEs of a scan by one name did not reach a workload that ran the other. They
meet now, where the workload's reference, the pod's status or the scan says that they are one. And
the scan of `web:latest` in one registry no longer removes what the scan of another registry's
`web:latest` found.

What to do:

- Send the last scan again of every image that a workload names without a tag, or with both a tag and
  a digest. Its name in the graph changes at the next dump, and what older scans found stays with the
  old name: until the image is scanned again, the routes through its CVEs are not on the board.
- These routes have new ids afterwards. Suppressions, tickets and verdicts recorded on them do not
  carry over: triage them again.
- With two such registries, the first scan of one still removes what the other's scans found before
  the upgrade. Send the last scan of both.
- Expect new routes where a scan meets a workload for the first time. A merge gate can block on them.
- If you start to scan an image under another registry's name, what was found under the first one now
  stays until `GRAPH_TTL` (off by default) prunes it.

### Large scans: send them once again

**Affects you if** you send reports larger than one message of the event bus - 1 MiB on a default
NATS, about 3,000 rows of a Trivy report - and either the image's name has a registry host
(`registry.example.com/acme/web`), or `THREATINTEL` is on.

Such a report is split into several messages, and some held only edges, without the image and the
CVEs they belong to. The image was then in the graph, but not joined to its libraries and their
CVEs, and a known-exploited CVE kept the weight of its severity. Each message now carries the images
and the CVEs its edges need.

What to do:

- Send the latest report of those images again. The routes through their CVEs appear at the next
  pass. They are not new: the engine could not see them before.
- `perspectivegraph_graph_pending_edges` goes down within 7 days, as the old edges are dropped.

### KEV and EPSS now reach the CVEs already in the graph

**Affects you if** `THREATINTEL` (`threatIntel.enabled`) is on.

The feeds were asked only when a scan arrived. A CVE that CISA listed later stayed "not exploited"
until its image was scanned again. And a scan that came while a feed could not be read wrote "not in
KEV" over what the graph knew, so a P1 route could become P3. The backend now looks up the graph's
CVEs again about every 6 hours: one request to CISA, and one to FIRST for every 100 CVEs. A feed that
cannot be read changes nothing.

What to do:

- Nothing. Expect scores and priorities to move without a new scan: a route can become P1 on the day
  its CVE enters KEV.
- For a CVE that is in KEV and that EPSS does not score, `epss` in the API is now null. It was 0,
  which reads as a measured probability. If a script reads the field, let it accept null.

### A Falco alert counts for 24 hours

**Affects you if** you send Falco alerts to the engine.

One alert, of any priority, put every route through its container at P1 for as long as the container
existed, and `GRAPH_TTL` did not end that. An alert now counts for 24 hours from the time it carries,
and only from priority Notice on. After that the routes go back to their own priority. GraphQL still
says of the container when its last alert fired, and which rule: `runtimeAlertAt`, `runtimeRule`.

What to do:

- Expect routes to leave P1 at the upgrade. An alert stored by an earlier version has no time, so
  nobody can tell how old it is, and it does not count.
- To count alerts for longer, or for less, set `FALCO_ALERT_WINDOW` (Helm: `graph.alertWindow`), for
  example `72h`.
- An instance that shows the sample data loses its runtime-confirmed routes. Run `make seed` again,
  and set `FALCO_ALERT_WINDOW=8760h` to keep them for a year.

### Semgrep: CRITICAL, HIGH, MEDIUM and LOW count

**Affects you if** you send Semgrep reports.

Semgrep's rules have had these severities since 1.72, beside ERROR, WARNING and INFO. The engine did
not know them: a CRITICAL finding was stored as `UNKNOWN`, with less weight than an INFO. Each now
counts as what it says. And a report was refused as a whole when one rule wrote its `cwe` or `owasp`
as a text and not as a list; both are read now.

What to do:

- Expect higher scores at the next scan. Routes through such findings can become P1 or P2, and a
  merge gate can stop a change that it let pass.
- If a report was refused with `cannot unmarshal string`, send it again.

### Cloud Custodian: the account, administrator roles, and what is left out

**Affects you if** you send Cloud Custodian's exports.

- `?account=` (`-account`) was ignored, so the databases or load balancers of two accounts became one
  asset when they had the same name. It now counts when the bundle has no `account_id`. If the two
  name different accounts, the bundle is refused.
- A role with `AdministratorAccess` was recognised only by a field that Custodian does not write. The
  engine now reads the ones it writes, `c7n:AttachedPolicies` and `c7n:MatchedPolicies`.
- Resources of a type the engine does not read were left out, and nothing said so. The answer now
  counts them by type, in `ignored`, and `perspectivegraph ingest` prints them.

What to do:

- If you send `?account=` and no `account_id`, the ids of databases, load balancers and instances
  change at the next export: triage the routes through them again. The old copies stay until
  `GRAPH_TTL` (off by default) prunes them, unless you send the exports with `?snapshot=`.
- Expect new routes to administrator roles. Custodian writes a role's policies only if you ask for
  them: [the manual](manual/onboarding.md#cloud-custodian-cloud-inventory--iam) has the policy.
- Look at `ignored` once: a data store that is counted there is not on the board.

### A tag can say that a store is not sensitive

**Affects you if** a bucket or a database is marked as sensitive because of its name, and has the tag
`crown-jewel=false`, or `classification`, `data-classification`, `data` or `sensitivity` set to
`public`.

An untagged store with a telling name, such as `customer-exports`, is marked as a guess: the
dashboard shows "sensitive asset (inferred)". A tag that said no was ignored. It now takes the guess
back for as long as it is there. It takes back nothing else: not what a classifier found, and not
what another tag says.

What to do: nothing, if your tags are right. The routes to such a store leave the board at the next
export, and a merge gate that stopped a plan because of one lets it pass. Whoever may write the tags
of a store can do this, so check that the right people can.

### The path behind a suppressed or refuted one is listed

**Affects you if** you have suppressed paths, or recorded the test result `refuted` on one.

The list has the likeliest path from an entry to a sensitive asset. When somebody suppressed it, or
a test refuted it, another open path between the same two was not listed at all. The list now has
the next likeliest too, up to the first that nobody has decided on. No alert announces the paths that
come into the list with the upgrade: an earlier release did not look behind such a path, so nothing
says when they opened. From then on, one that opens there is announced like any other.

`criticalPaths`, `activePaths`, the exports and the remediation plan count them, so these numbers
can go up. The trend does not count them, nor do the merge gate, the commit statuses and the
comments on pull requests: a suppression has no effect there.

What to do: look at the paths that the list shows after the upgrade, and decide on each of them.

### A path that is still open is not called resolved

**Affects you if** you follow the drift alerts or the MTTR, or `GOVERNANCE_BACKEND=postgres`.

When a likelier path opened between the same entry and sensitive asset, the older one left the list,
and the engine took it for fixed. The alert named it as resolved, and the MTTR counted it. When the
likelier path was closed, the older one came back as a new path, with a new age. The engine now
looks in the graph whether such a path is still open. If it is, it keeps its age, and no alert names
it. What the history recorded before the upgrade stays as it is.

What to do: nothing. With `GOVERNANCE_BACKEND=postgres`, the first start adds two columns to
`history_paths`. That makes the database newer than earlier releases understand, so they refuse to
start against it: to roll back, restore the backup taken before the upgrade.

### `ANALYZER_INCREMENTAL` is ignored

**Affects you if** you set `ANALYZER_INCREMENTAL=true` (`backend.analyzerIncremental`).

With it, a pass read only what a source had observed since the pass before. What was observed earlier
and reached the graph late - the last part of a large report, a scan of an earlier date - was left
out, and its paths were missing until the next full read, up to 20 passes later. Every pass now reads
the whole graph, and a start with the setting on logs a warning.

What to do: remove the setting. With a large graph in Apache AGE, a pass takes longer without it:
`perspectivegraph_analyzer_snapshot_seconds` has the time that the read takes. Copy the graph into
[plain tables](#the-graph-in-plain-tables), which are read 13 to 27 times faster.

### A report outlasts an hour without the database

**Affects you if** the graph's database is sometimes away for more than four minutes, or you watch
`perspectivegraph_broker_dead_lettered_total`.

A report that could not be written was tried 8 times in about 4 minutes, and then moved to the
dead-letter stream. So a longer outage lost the reports that arrived in it, although their senders
got a 202. A report is now tried for an hour, about once a minute.

What to do:

- Nothing for the bus: the backend changes its two consumers when it connects, on the embedded bus
  and on a NATS server of your own.
- If the database was away that long before the upgrade, and a source has not sent its report since,
  send it again. Connectors have read again by themselves.
- A report that can never be written reaches the dead-letter stream, and the alert on it, after an
  hour. Until then the log has a warning at each try.
- If you go back to an older release, a report that has failed 8 times by then is dropped without a
  dead letter: send it again.

### A full disk under the embedded bus

**Affects you if** the bus runs inside the backend (`NATS_EMBEDDED_DIR`), as it does in
`docker-compose.yml`, or you watch `perspectivegraph_broker_connected`.

Once the disk had been full, the backend answered 502 to every report until somebody restarted it,
also after there was room again. Now a line of the log names the directory, and
`perspectivegraph_broker_connected` is 0 while the disk is full. When there is room again, the
process ends, to be started again. With no space at all at the start, it ends at once and names the
disk.

What to do:

- If you run the backend without Compose or Kubernetes, see that something starts it again when it
  ends, such as systemd with `Restart=on-failure`.
- `perspectivegraph_ingest_requests_total{result="failed"}` counts the reports that the bus did not
  take.

### `ingestCoverage` lists the connectors

**Affects you if** you use connectors, or read `ingestCoverage` from the API.

The list held only what was sent to the ingest port. It was empty where connectors alone feed the
graph, and with a scanner beside them the dashboard said "all reporting" while a connector failed.
The connectors are now in the list, with two new fields: `failing`, for a connector whose last run
failed or read only a part, and `lastError`, which says why. `falco` is never `stale` any more: it is
silent while nothing happens.

What to do:

- If a script reads `firstSeen` or `lastSeen`, let it accept null: a connector that has never read
  anything has neither.
- If a script counts the sources, expect one more for each connector. With several replicas the list
  is that of the replica that answers, and only the one that runs the connectors has them.

### The AWS connector without the permissions for EKS Pod Identity

**Affects you if** the AWS connector runs in `sdk` mode, the Region has EKS clusters, and the
connector's role lacks `eks:ListPodIdentityAssociations` or `eks:DescribePodIdentityAssociation`.

The connector logged a warning and took the read for complete. So it retracted the links from service
accounts to IAM roles that it had found before, and their routes left the board as if they were
fixed. It still logs the warning, and retracts nothing of EKS while a permission is missing.

What to do: give the role the two permissions. `deploy/aws` has them, and so has the AWS-managed
`SecurityAudit` policy since November 2026. Until then a cluster or an access entry that you delete
stays in the graph, unless `GRAPH_TTL` prunes it.

### The AWS connector reads several accounts and functions at a time

**Affects you if** the AWS connector runs in `sdk` mode and a read ends in `context deadline exceeded`,
in `lastError` of `GET /connectors`.

Accounts were read one after the other, and so were the functions of each. Where the time was not
enough, the accounts at the end of the list were never read. Up to four accounts, and four functions
in each, are now read at a time, and with more than four accounts each read begins with others.

What to do: if the error is still there after the upgrade, raise the setting it now names,
`CONNECTOR_TIMEOUT` (Helm: `connectors.timeout`, two minutes unless set). For `awscollect` it is
`-timeout`, 90 seconds unless set.

### The KEV hold-out grades by the day CISA added the CVE

**Affects you if** `KEV_HOLDOUT` (`kevHoldout.enabled`) is on.

A forecast that came due while the KEV list could not be read was graded `refuted`, for good. One
that was graded late also counted a CVE that had entered KEV after the window. Now nothing is sealed
or graded without the KEV list, and the day CISA added the CVE decides.

What to do: nothing. The verdicts filed before the upgrade stay as they are. If the backend's log
says `KEV fetch failed` for a day on which forecasts were graded, read the hold-out's figures of
that time with care.

### `/ingest/events` refuses a value that can never be right

**Affects you if** you send events of your own to `/ingest/events`.

A node without an `id`, an edge without an end, a flag such as `internet_exposed` written as the
text `"true"`, and an `exploit_probability` of `50` for 50% were taken with `202`. They did nothing,
or the wrong thing: `50` counted as certain. Such a body is refused now with `400`, nothing of it is
taken, and the answer names the element, as in `.nodes[1]`. So is an event with a misspelt list,
`node` for `nodes`, when it has no other.

What may be a slip is still taken, and the answer names it in `warnings`: a field that nothing reads,
and an edge without a probability, which counts as 0.01, as before.

What to do: let your job fail when the answer is not a `202` (`curl --fail-with-body`), and read
`warnings` once. [The manual](manual/onboarding.md#5-network-topology---now-auto-discovered) has the
rules.

### Two reports in one file are refused

**Affects you if** you put several JSON documents into one file, such as one export for each account,
and send that, or give the merge gate a file with two Terraform plans.

Only the first document was read, and nothing said so. The file is refused now, for every source but
Falco, whose alerts may follow one another.

What to do: send each report by itself. What was in the second one is not in the graph until you do.

### Data classification: more words count, and an unknown label is refused

**Affects you if** you send reports to `/ingest/dataclass`.

`secrets`, `credentials`, `personal` and the types of Macie's findings
(`SensitiveData:S3Object/Personal`) marked nothing, and nothing said so. They mark the store as
sensitive now, and `warnings` in the answer names a word that is still not known. A `label` other than
`Bucket` or `Database` made a bucket of that name. `RDS` now means a database and `S3` a bucket, and
with any other word the report is refused. Of several records for one store only the last one
counted. What the classifier found counts now, in whatever order the records come.

What to do:

- Send the last report again, and read `warnings`. The manual has
  [the words](manual/onboarding.md#data-classification-macie-or-a-dlp-tool).
- Expect new routes, to the stores that are marked for the first time. A merge gate can block on them.
- A bucket that such a label made stays until `GRAPH_TTL` (off by default) prunes it.

### Scans of files, Semgrep reports and alerts of machines have their own names

**Affects you if** you send reports of `trivy fs` or `trivy repo`, Semgrep reports with `slug` and
without `repo`, or Falco alerts about processes outside containers.

The scans of `.` of all projects were one image, `.`. Semgrep reports without `repo` were all on the
repository `unknown-repo`, and the alerts of all machines on the container `host`. Now a scan of
files is named after `repo` or `slug`, and its folder: `./payments-api`, `./payments-api/backend`. A
Semgrep report takes the name in `slug`, and an alert belongs to the machine in its `hostname`.

What to do:

- Send the last reports again, with `?repo=`. Where nothing names a report, `warnings` in the answer
  says so.
- What came before stays under the old names (`.`, `backend`, `unknown-repo`) until `GRAPH_TTL` (off
  by default) prunes it.

### Each package has its own fix for a CVE

**Affects you if** you scan images with Trivy.

A CVE that two packages have, each with its own fix, showed the severity and the fixed version of one
of them everywhere: the comment on a pull request could tell you to upgrade a Go module to the version
of a Debian package. A route now shows those of the package on it, and the advice names the package.

A CVE without a CVSS score was given the score 0, and the step to it counted as weighted by CVSS. It
counts as weighted by severity now, so the confidence of its routes is a little lower, and `cvss` in
the API is `null`. A score by CVSS 4 is read where there is no other.

What to do: send the last scan of your images again. A script that reads `cvss` has to expect `null`.

### A Python package is one, in a scan and in an SBOM

**Affects you if** you scan images with Python packages that have a `_` or a `.` in their name, or
send an SBOM beside the scan.

Trivy writes `typing_extensions` where an SBOM has `typing-extensions`, and `v1.21.0` for Go's
standard library where Syft has `go1.21.0`. Each pair was two packages on the board, and the one from
the SBOM showed no CVE. They are one now.

What to do:

- The routes through such a Python package have a new id after the next scan, and so have those
  through Go's standard library if your Trivy is an older one that writes `1.21.0`. Suppressions,
  tickets and verdicts recorded on them do not carry over: triage them again.
- Send the last SBOM again after the scan, with the `purl` of each component. Without it, a package
  that a list names `typing_extensions` does not meet the one in the scan any more.

### Connectors: a replica that takes over reads at once

**Affects you if** you use a connector and run the engine on PostgreSQL in Kubernetes, or read
`GET /connectors` in a script.

After a rolling update, or when the replica that runs the connectors stopped, the next read came up
to a whole `CONNECTOR_INTERVAL` later. The replica that takes over reads at once now. The other
replicas said in `GET /connectors` that no connector had ever run. They now say
`"readBy":"another replica"`.

What to do: nothing, unless a script reads `lastRunAt`. It is left out until the first run, where it
was the year 1.

### The MTTR counts every repair

**Affects you if** you follow `mttrSeconds` or `resolvedPaths` (`history` in GraphQL), or
`GOVERNANCE_BACKEND=postgres`.

The MTTR was the mean over the closed paths, each with its last opening only. When a path came
back, the time that its repair had taken left the mean, and `resolvedPaths` went down. So the MTTR
got better when slow repairs were undone. Every repair now counts and stays counted: `mttrSeconds` is
the mean over all of them, and `resolvedPaths` is their number.

The first start counts the repairs that the closed paths still show. Those lost before the upgrade
stay lost. From then on both figures can be higher than an earlier release would have said.

What to do: nothing. With `GOVERNANCE_BACKEND=postgres`, the first start adds the table
`history_repairs`: to roll back, restore the backup taken before the upgrade.

### The history keeps the last 10,000 closed paths of a tenant

**Affects you if** you read the file in `HISTORY_PATH`, or the table `history_paths`, yourself.

The history kept every closed path for ever. A release of an image gives the paths through it new
ids, so the file or the table grew with each release, and every save writes the whole file. The
history now keeps the 10,000 paths of each tenant that were resolved last. The first passes after
the upgrade delete the older ones. The MTTR keeps their repairs. If such a path comes back, it
counts as new and not as a regression.

What to do: nothing, unless you want to keep the older ones: then copy the file or the table before
the upgrade.

### A restart with the graph in memory resolves no path

**Affects you if** the engine runs without its database, so with the graph in memory, and
`HISTORY_PATH` is set.

After a restart that graph is empty until each source reports again. The first pass recorded every
open path as resolved, and each came back as a regression: its age began again, `reopens` went up,
and the MTTR counted a repair that nobody made. Such a path now stays open and keeps its age. It is
resolved if it is not back a day after the start, or if it was last listed more than a week ago.

What to do: nothing. The false repairs of earlier restarts stay in the MTTR. To be rid of them, stop
the engine and move the file in `HISTORY_PATH` away: the ages and the trend then begin again too.

### `ANALYZER_MAX_HOPS` limits the search in the database only

**Affects you if** you set `ANALYZER_MAX_HOPS` (`backend.analyzerMaxHops`) without
`ANALYZER_DB_PATHS=true`.

The manual called it the longest path searched for, and advised to lower it when a pass is slow.
But only the search in the database, which Apache AGE offers, reads it. The search in process,
which is the default, finds paths of any length. The engine behaves as before; the manual now says
what the setting does.

What to do: remove the setting, as it has no effect. Suppress the paths that are too long for you to
act on.

### Today gives an all-clear only after a search

**Affects you if** you read the dashboard's front page, or if a SIEM, a GRC tool or an agent reads the
exports or the MCP server.

- A sensitive asset that the internet reaches directly, such as a tagged database with a public
  address, has no route, because there is no step to take. Today said "Nothing sensitive is reachable
  today" about it, and only a policy card counted it. The headline now counts it and names it.
- So does an asset behind a route so unlikely that no simulated attack took it. A chance that small is
  written as "under 1%", not 0%: an asset's, a route's, and that of each of its hops.
- The same all-clear stood there when no asset was marked sensitive, when nothing was exposed to the
  internet, and before the first analysis. Today now says which of the three it is, and links to
  [the two markers](manual/onboarding.md#3-the-two-markers-that-make-paths-appear).
- The exports, the assistant and the MCP server said no more than "no attack path" in these cases, and
  about the public database. They now say why that is not an all-clear: both exports in the header
  `X-PerspectiveGraph-NotAllClear`, the OSCAL file in the description of the result too, and the MCP
  tool `get_posture` in `notAllClear`. With a token limited to some applications, they also say when
  a path of other applications leads to a sensitive asset that the token can see.

What to do: expect the number of reachable assets to go up if you have such assets. Let the job that
collects the SIEM feed read the header: without a route the feed is an empty file. The routes, the
scores and the merge gate stay as they are. In GraphQL, `posture` has three new fields: `entryPoints`
and `crownJewels` (at 0, there was nothing to look for), and `notAllClear`.

### The dashboard says when the analysis has stopped

**Affects you if** you read the dashboard, or follow `status` in GraphQL.

When the analysis failed and the API could still answer, the dashboard showed the last result with a
green dot, however old it was. The engine now says when the next analysis is overdue, in the new
field `status { stale }`. The dashboard then shows an amber dot and the age of the data, and Today
says of when its answer is. It takes a little over an hour at the default `ANALYZER_INTERVAL`, and
about ten minutes with the graph in memory. With many tenants or large graphs it takes longer, by
three times what it takes to analyse all of them once. A graph that nothing changes stays fresh: the
engine analyses it again before that, now by the clock too, where many tenants or long passes made it late.

What to do: nothing. If you see the amber dot,
[Operations](OPERATIONS.md#health-and-what-it-now-refuses-to-hide) says where to look.

### A store that cannot be read no longer empties the dashboard

**Affects you if** you read the dashboard, or a script of yours polls `status { fingerprint }`.

When the engine could not read one of its stores, for example the one with the test results, the
dashboard showed an error, and no route if you had just opened it. It now shows what the engine could
read. A line at the top begins with `Missing here:`, names the parts that are missing and gives the
reason. It goes when everything is there.

`status { fingerprint }` now also moves when a suppression, a ticket or a test result is recorded,
changed or taken back, so an open page shows within seconds what a colleague has changed. While one of
the three cannot be read, it ends in `:unread`.

What to do: nothing for the dashboard. A script that loads everything again when the fingerprint moves
does so more often. [Operations](OPERATIONS.md#health-and-what-it-now-refuses-to-hide) says what a
query of your own gets when a store cannot be read.

### Limited to some applications: the risk and the count of violations are your own

**Affects you if** a token or an OIDC claim limits somebody to some applications, or if you choose an
application in the dashboard's menu.

A limited reader got their own routes, under the risk and the number of violations of the whole
tenant. `riskSimulation` without arguments now covers their part of the graph: what belongs to those
applications, and what is connected to it. The engine simulates that part once for each analysis.
Four fields are null in that answer: `sensitivityLow`, `sensitivityHigh`,
`mixtureCompromiseProbability` and `profileCompromise`. Name a number of trials to get them:
`riskSimulation(iterations: 2000)`. `posture { policyViolations }` is now how many violations the
reader can list. `status`, `history` and the calibration are still the tenant's.

In the dashboard, a chosen application was set against everybody's routes: "2 of your 8 open routes".
Its changes are now counted against its own routes, and what is about the whole environment says so.
So do the figures of the Accuracy page. There, a limited reader is also told that the list of outcomes
has only those on their own routes, so it can be shorter than the figures say.

What to do: a script that reads these numbers with a limited token gets smaller ones. A reader without
a limit gets the same as before.

### The list of attack paths goes past the first 100

**Affects you if** you have more than 100 open paths, or many suppressed ones.

The dashboard loaded the first 100 paths of the ranking and did not say that there were more. The
suppressed ones were among them, so each decision took an open path off the page: after a hundred
decisions the list was empty, whatever was still open. A link to a path further down said that it may
have been fixed. The list now has the 100 most urgent open paths, says how many there are, and
**Show 100 more** loads the next ones. The suppressed ones are loaded apart, and a link opens its path
wherever that ranks.

What to do: nothing. If you set `EXFIL_ALERT_THRESHOLD`, know that one load of the page now counts up
to 100 suppressed paths beside the 100 open ones.

### A decision stays with the path it was made on

**Affects you if** you suppress paths, open tickets or record test results in the dashboard.

While no path was chosen in the list, the page showed the first one of the ranking. When a new
analysis put another path first, the page changed to that path and kept the form that was open, with
everything typed in it. The decision was then recorded on the other path. The page now keeps the path
it shows until you choose another, and each path has its own forms.

What to do: look once through the decisions made in the dashboard. A note that speaks of another path
than the one it is on was recorded this way: take it back, and record it again on the right one.
`$API` is the address of the backend; add your `Authorization` header if it needs a token:

```bash
curl -s "$API/suppressions"
curl -s "$API/tickets"
curl -s "$API/validations"
```

### Triage on a line of the list holds for 30 days

**Affects you if** you suppress paths with **Triage** on a line of *Attack paths*, or with the key `t`.

A decision made there had no expiry, and nothing said so. It now holds for 30 days, as the form on
the path's page proposes, and the line says it before you choose. Then the path is back on the board.
The decisions already recorded stay as they are.

The name went wrong in two ways. The field was gone after the first letter, so `stan` was recorded as
`s`. And the browser remembered one name for two people: who got the last ticket was also written
down as who accepted the next risk. The two names are now apart, and the one that will be recorded is
always in the field.

What to do: look for decisions without an expiry, or with an owner that is not who decided, and record
those again. `$API` is the address of the backend; add your `Authorization` header if it needs a token:

```bash
curl -s "$API/suppressions" | jq -r '.suppressions[] | [.path_id, .owner, .expires_at // "no expiry"] | @tsv'
```

### A decision that cannot be saved is refused, and changes nothing

**Affects you if** suppressions, tickets or verdicts are kept in files (`SUPPRESSIONS_PATH`,
`TICKETS_PATH`, `VALIDATIONS_PATH`; `persistence.enabled` in the chart), or a script reads the answer
of `POST /validations/import`.

With a full disk, such a write was answered with an error and counted all the same, until the next
restart took it back. A ticket was sent to `TICKET_WEBHOOK_URL` before it was saved, once more for
each try. The log did not say why. A report of verdicts was answered with 400, as if it were wrong.

Now nothing changes until the file is written: the path stays on the board, and no tracker hears of
the ticket. The answer is 500, and the log names the file. A report stops at the first verdict that
cannot be saved: `error` names that finding, and `results` has only the ones before it.

What to do: after a 500, make room on the disk and send the same again. Send a report as a whole: its
findings are judged together, and each test counts once.

### Suppressions, tickets and verdicts refuse what cannot be meant

**Affects you if** a script posts to `/suppressions`, `/tickets` or `/validations`.

A field that the request does not have was ignored, and the answer was 200. So `ttl_days: 30`, or
`ttlDays: -30`, made a suppression that never ends, and one whose `expiresAt` was in the past hid
nothing. All of these are now refused with a 400, which says what is accepted.

An id that no attack path has is still taken, so a script that writes its decisions ahead goes on
working. The answer to `/suppressions` and `/tickets` then has a `warning`, as the one to
`/validations` has.

What to do: run your scripts once and look for a 400: take out the field it names. Look for
suppressions that should have ended:

```bash
curl -s "$API/suppressions" | jq '.suppressions[] | select(.expires_at == null)'
```

(`$API` is the address of the backend; add your `Authorization` header if it needs a token.)

### Today lists the open tickets, and marks those whose path is gone

**Affects you if** you open tickets on attack paths.

A ticket could be closed in the dashboard only on the page of its path. That page goes when the fix
works, so the ticket stayed open, and no page showed it. **Today** now has a list **Open tickets**,
with those whose path is gone first, each with a **Close** button. `GET /tickets` says the same in
`route_state` and `route_resolved_at`. An administrator who is limited to some applications can now
close a ticket after its path is gone.

What to do: go through the list once. Close what is done. A path of a Kubernetes pod can have a new id
after the upgrade (see "Attack paths keep their id through a rollout"), and its ticket is then marked as
if the path was gone. If the work is not done, open a ticket on the new path before you close the old
one. The tickets from before the upgrade do not say which application they are about: when their path is
gone, only an administrator of the whole tenant sees them.

### A ticket says whether the tracker took it

**Affects you if** `TICKET_WEBHOOK_URL` is set, or a script posts tickets.

A ticket that the tracker refused, or did not answer, looked like one it took. Only the log had a
line, and the engine never sent it again. Now the ticket has `sent_at` or `send_error`, the path's page
says "Not sent to the tracker" with the reason, and **Send again** sends it once more. So does a
`POST /tickets` for the same path. When the tracker's answer gives the address of the ticket's page,
the dashboard links to it. `perspectivegraph_outbound_failures_total{kind="ticket"}` counts the failures.

The answer to `POST /tickets` has `"existing": true` when the path had a ticket already, and the audit
log no longer has another `ticket.create` for it.

What to do: if your receiver can keep a ticket and still answer with an error, let it recognise the
ticket's `id`, which is the same each time. Tickets from before the upgrade have neither field, and are
not sent again. If the tracker does not have one of them, close it and open it once more.

### A drift alert that was refused is sent again, and a path that opened during a restart is told

**Affects you if** `ALERT_WEBHOOK_URL` is set.

An alert was sent once. If the chat answered with an error, or not at all, nobody was told of those
paths, then or later. And unless `GOVERNANCE_BACKEND=postgres`, the first analysis after a restart
sent nothing, so a path that opened while the engine was down for its upgrade was never announced.

An alert that is not taken now waits, and is sent again with what has changed since: after a minute,
then after longer pauses, ten minutes at most. If the receiver asks for more time, it gets it, up to an
hour. The alert waits in memory, so a restart before then loses it; the paths are on the board all the
same. With `HISTORY_PATH` set, the first analysis after a start tells what opened and closed while the
engine was down. [The manual](manual/working-the-findings.md#what-an-alert-tells-and-when)
names the one path it cannot tell you of. In Slack's format an alert names the first 20 new paths and
counts the rest.

An alert goes out once the posture history has the change. One that a dropped connection to
PostgreSQL held back was lost; a later analysis now sends it. While the database cannot take the
change, the log says so, and the analysis tries again, less often each time.

An engine with its graph in memory and `HISTORY_PATH` set, to which no report came for a day after its
start, sent every recorded path as resolved, again and again. It now sends nothing before a report comes.

A receiver can refuse an alert for its text: the names in it come from your assets, and it can be too
long. The alert is then sent once more with the numbers alone. In the `generic` format it has two new
fields, `appeared_total` and `resolved_total`, and in that case the lists are null.

What to do:

- Expect an alert at the start after this upgrade if the list of paths changes with it. The paths
  behind a suppressed or refuted one are not in it.
- If the receiver takes an alert but its answer is lost, the same alert can arrive twice.
- An address that answers with a redirect to a page (301, 302 or 303) never got the alert, and counted
  as delivered. It counts as a failure now. If the log names another host, put that address in
  `ALERT_WEBHOOK_URL`. The same goes for a ticket and `TICKET_WEBHOOK_URL`; the path's page names the
  host too.
- `perspectivegraph_outbound_failures_total{kind="alert"}` counts the attempts that failed.

### Comments and statuses on pull requests no longer hold up the analysis

**Affects you if** `GITHUB_TOKEN` or `GITLAB_TOKEN` is set.

They were sent during the analysis, and each that got no answer took ten seconds. So a forge that did
not answer held up the board, the alerts and the gate, for every tenant. They are sent beside the
analysis now. A forge that does not answer, or says that there were too many calls, is left alone for a
minute, then for up to ten, or for as long as it asks, up to an hour. After that it is told what is
true by then.

Of many open paths at most ten get a comment, the likeliest first, and the last comment says how many
more there are. A comment no longer calls a path "verified", or "actively exploited" after a runtime
alert. It says "open attack path", with an estimated likelihood and the confidence in it, and in which
hour a sensor fired. The comments on open pull requests change once after the upgrade.

One comment no longer keeps the others back. Where the token may not edit it, for example because
another bot user wrote it, the engine writes its own beside it. Where the forge refuses the text, the
engine does not send it again until the text changes, or the engine restarts. An answer that quotes a
comment of the engine's stays as it is.

What to do:

- A path of a Kubernetes pod or an Auto Scaling group can have a new id (see "Attack paths keep their id
  through a rollout"). An open pull request then gets a new comment on it, and the old one stays as it
  was: delete the old one, or leave it until the pull request is closed.
- If a script of yours reads the comments, it may have to wait a few seconds after a scan.
- If one reads the log, `pr commenter failed` and `pr check failed` are now `not delivered`, `the forge
  refused it` and, for one text, `the forge did not take this comment`.
  `perspectivegraph_outbound_failures_total`, kinds `comment` and `status`, counts them all.

### A path that starts from leaked credentials says so

**Affects you if** you set `SEED_IAM_USERS=true` (Helm `backend.seedIamUsers`).

With the setting on, a path that exists only if the credentials of an IAM user leak looked like any other.
The OSCAL file, the comment on a pull request and the assistant called the user internet-exposed. The
dashboard now says *if its credentials leak*, and the others say it in their own words. A user who is
a sensitive asset, an administrator for one, was called "open to anyone"; the reason and the factors of
its priority now name its credentials.

In GraphQL a path has the new field `entry`: `internet`, `public` for an asset open to anyone, or
`credential`. A record of the SIEM feed has `entries`, the kinds on the paths through the asset.

What to do: nothing. To work on the two kinds of path one after the other, select by `entry`.

### The reason of a likely route no longer says "on evidence"

**Affects you if** something reads the words of `priorityReason`, from the API or from the MCP server.

A route that is likely (80% or more) into a high-value asset is P1 when its confidence is medium or high.
A CVSS score is enough for that, and a CVSS score is an estimate. The reason said all the same "on evidence
rather than assumption". It now reads "an attacker is likely (81%) to complete this route into a
high-value asset, and that rests on more than default weights". Which routes are P1 has not changed.

What to do: a filter on the old words needs the new ones. `priorityLabel` is the better field for it.

### The policy violations name every asset

**Affects you if** you read `invariantViolations` or `posture.policyViolations`, or the card *Policy
invariants broken*.

For a rule about a path, such as `no-internet-to-unsigned-image`, the list had one violation per entry
point: the nearest asset that breaks the rule. With two unsigned images behind one load balancer it named
one, and the other only once the first was signed. It now has one violation per asset, with the way to it
from the nearest entry. The numbers change with nothing changed in the estate: up where one entry leads to
several such assets, down where several entries lead to one.

`invariantViolations(limit: N)` returns the first N of each rule, and the new field `total` says how many
the rule has. The log has one warning per broken rule, with `violations=<how many>`, not one per violation.

What to do: set a threshold on the number anew after the first analysis. The merge gate does not read it.

### `MITIGATES` is drawn, not walked

**Affects you if** you send `MITIGATES` relationships to `/ingest/events`. No built-in source does.

The relationship joins a control to what it protects. The engine took it for a step an attacker can make:
a web application firewall that faces the internet became an entry to everything behind the weakness it
protects, and the risk went up. It is now shown in the graph only. No path, simulation, policy check or
merge gate goes along it, and it lowers no score.

What to do: nothing. The paths that went over a control disappear at the first analysis, with the risk
they added, and a merge gate that was red because of one turns green.

### A name that several assets have is refused, with their ids

**Affects you if** a script or an agent calls `kShortestPaths` or `whatIf`, or the MCP tools
`routes_to_target` and `simulate_fix`, with names instead of ids.

Two accounts can each have a role `platform-admin`. By name, the answer was about one of the two, and
not always the same one: it could say that nothing reaches the role, or that a cut changes nothing.

Such a name is refused now, and the error lists the ids to choose from. `kShortestPaths` also refuses
a name or an id that no asset has; it answered with an empty list, as for an asset that nothing
reaches. In `whatIf`, what no asset has still cuts nothing: `removedEdges` is 0. An id gets the same
answer as before.

What to do: where a name repeats, pass the id. `riskSimulation { crownJewels { id name } }` gives the
ids of the sensitive assets, and so does the tool `get_posture`.

### `kShortestPaths` gives no priority to a route that is in no ranking

**Affects you if** a script reads `priority` or `priorityLabel` from `kShortestPaths`. That query
returns the routes that `attackPaths` ranks and others beside them. It gave each of them the priority
0 and an empty label, which reads as the least urgent. A route that `attackPaths` lists now has the
same priority in both answers. Another one has null in both fields.

What to do: let the script accept null there.

### The generated NetworkPolicy selects the pods of the workload

**Affects you if** you applied a generated NetworkPolicy, by hand or by merging a fix pull request.

The policy selected the pods with the label `app: <name of the pod>`. A pod seldom has that label, so
the policy was accepted, selected nothing and left the route open. It now selects them by the labels
they have in the cluster dump, without those that change with each roll-out.

A policy does not take away what another one allows, and most network plugins apply none to a pod that
uses the network of its node (`hostNetwork: true`). The file now says so, with the command that lists
the policies. For a pod on the network of its node, and for one in `kube-system`, it is a draft.

What to do: send the cluster dump again, take the new file and apply it. Check from outside that the
route is closed before you suppress it. This lists the old ones, and which pods each selects:

```bash
kubectl get networkpolicy -A | grep perspective-deny-ingress
```

### The fix for an IAM escalation denies the actions that the engine found

**Affects you if** you applied a generated "Block privilege escalation for ..." file, by hand or by
merging a fix pull request.

The file denied one fixed list of 11 actions. A user who can add itself to a group, or change the
policies of its group, was not held by it, and neither was a role or a user that is an administrator
already. The file now denies the actions of each technique that the engine found for that role or
user, and the one that would take the Deny off again. For an administrator the fix is now "Scope down
IAM role ..." or "Scope down IAM user ...", and for a role of IAM Identity Center "Change the permission
set of IAM role ...". These two are drafts, because you have to say what it needs instead.

What to do: open the route again, and apply the new file in place of the old one. In AWS the old
policy has the name of the role or the user in lower case, with a hyphen for every character that is
no letter and no digit, and ends in `-block-privesc`: `my-role-block-privesc` for `My_Role`.

### Roles of a Kubernetes cluster get a fix for the cluster

**Affects you if** you send cluster dumps or read EKS clusters, and applied a generated fix for a route
that goes by a role of the cluster.

The fix was Terraform for an AWS role with the name of the Kubernetes role. It could not close the
route, and where the AWS account has a role of that name, it changed that one. The fix is now a script
for the cluster: it takes the account out of the binding, takes away the EKS access policy, or says
which entry of `aws-auth` to take out. The binding itself stays, for other accounts can be in it.

What to do: look for the old files in your Terraform code, and take out the ones for a Kubernetes role:

```bash
grep -rnE 'perspective_(block_privesc|least_privilege)_' --include='*.tf' .
```

Send the cluster dump again, or let the connector read the cluster: until then the script does not know
the binding, and is a draft. When the cluster refuses the script, the binding has changed since: send
the dump once more, and take the new file.

A hop on which a Kubernetes role gives itself more is now ATT&CK technique **T1098.006** (Additional
Container Cluster Roles) and no longer T1098.003, which stays for IAM. What filters on the id of the
technique sees the new one.

### A generated fix says when it is a draft

**Affects you if** you applied a generated fix whose title begins with "Restrict public ingress to",
"Segment", "Scope down IAM role" or "Revoke", or a program reads the `kind` of a fix.

These files did not do what their title says. The first two added a rule to a security group, and the
open rule stayed. The third gave the role one more policy, and the broad one stayed. The last denied
the role everything on every resource, until somebody changed its `Resource`. They are now commands
that take the open rule or the broad policy away, and a Deny on the one bucket.

Where the engine does not know a value, the fix is a draft. The first line of the file says what to
fill in; so do the card in the dashboard, the text of the pull request, and the new fields `complete`
and `toFill`. A fix that is a script has the new `kind` `shell`, and its file name ends in `.sh`.

What to do: look for the old files, check that the open rule or the broad policy is gone, and take the
new file:

```bash
grep -rnE 'perspective_(restrict|segment|least_privilege|revoke)_' --include='*.tf' .
```

### Generated fixes have new titles and file names

**Affects you if** a script, an agent or a saved link names a generated fix by its title or its file
name.

Two assets with one name - a `web` in two namespaces, a role in two accounts - had one fix under one
title. The plan counted it for the paths of both, and its file closed the paths of one. Each asset now
has its own fix. The title says where the asset is, as in "Deny ingress to StatefulSet prod/web", and
adds the cluster, or the account and the Region, when the source says which. The file name ends in
eight characters that stand for the asset.

What to do: read the titles again. `remediationPlan(title:)` takes a title as this query gives it:

```graphql
{ remediationPlan { title filename } }
```

### The remediation plan leaves out suppressed paths, and says what stays open

**Affects you if** you have suppressed paths, or a script or an agent reads `remediationPlan`, the
`verification` of a fix, or the MCP tool `list_fixes`.

The plan counted suppressed paths too, and could put a fix first that served only them. It now has
fixes for the open paths alone. `pathCount`, `riskCovered` and `coveragePct` can be lower, and
`coveragePct` is a share of the risk on the open paths. A fix for a suppressed path is still on that
path's own page.

`pathCount` counts the listed paths that a fix cuts. Another path between the same two assets can take
the place of one. The new field `openAfter` is how many paths are left once the fix and every fix above
it in the plan are made.

`verified` is now true only when fewer paths are left after the cut. It was also true when only the
risk went down. A fix whose path has a parallel one can go from true to false: `expectedReduction`
still says how much risk goes. `pathsBefore`, `pathsAfter` and the paths of `whatIf` now include the
ones listed behind a suppressed or refuted path, as `criticalPaths` does.

What to do: a script that drops a fix with `verified: false` should read `expectedReduction` too.

### "Open fix PR" can be pressed again

**Affects you if** you open fix pull requests from the dashboard or with `POST /remediation/pr`.

It worked once for each file. After a try that failed half way, after the pull request was closed, or
when another one had put the same file on the default branch, every later try failed until somebody
deleted the branch. You now get the pull request that is open, or a new one with the files that the
default branch does not have. The answer has a new field, `existing`: true for one that was open
before, and `files` is then 0. When the default branch has every file, the answer is status 422.

What to do: close the fix pull requests that are open from before the upgrade, and ask for new ones,
because their files are the old ones. An earlier try can have left a branch without a pull request,
with old files on it: delete it before you ask again. This lists the branches:

```bash
git ls-remote --heads origin 'perspectivegraph/fix-*'
```

### A verdict on the asset moves no route

**Affects you if** you send red-team or BAS verdicts with `"scope": "target"`.

Such a verdict says that the asset was reached, or was not, by whatever route. It names a path only to
say which asset. The path was then shown as if somebody had tested it: P1 with "walked this route end
to end", or P3 and refuted. It now keeps its own band, and its `validation` is the verdict on the path
itself, or null. The verdict on the asset still counts in the precision, in the recall and in
`calibration.target`, and the Accuracy page lists it as "Asset reached" or "Not reached".

What to do: where a test walked that very path, or could not, record it once more with
`"scope": "path"`.

### Precision and recall count each test once

**Affects you if** you run the same red-team or BAS tests again and again, have several tools or people
who test the same routes, keep the verdicts in PostgreSQL (`GOVERNANCE_BACKEND=postgres`), or have
`KEV_HOLDOUT` on.

- On PostgreSQL a route that is tested every week counted once for each run, in the precision, the
  recall and the calibration. With the verdicts in a file it counted once. The latest test counts now,
  in both, whoever made it.
- A test of an asset (`"scope": "target"`) counted once for each route that it was filed on, so one
  asset could count as confirmed and as refuted. It counts once now, whichever of its routes the test
  names: a verdict keeps the asset's id (`asset_id`).
- With the verdicts in a file, what one `source` had found was lost when another one tested the same
  route. The last outcome of each source stays now.
- A missed route counted once more at each import of the same report, so the recall went down. The same
  `route` text from the same `source` counts once now. The list keeps each report of it.
- The graded forecasts of the KEV hold-out counted as tested routes, most of them as refuted. They are
  in `calibration.edge` only.

So `tested`, `precision` and `recall` can change once, with the upgrade, and on PostgreSQL the
calibration too. `GET /validations` also lists the outcomes that do not count any more, and marks them
with `"replaced": true`: every earlier report of a missed route, on PostgreSQL every earlier run, and in
a file the last one of each other source. When you delete a verdict, the newest one left on that route
counts again.

What to do: a script that counts the entries of `GET /validations` has to leave out those with
`"replaced": true`, or read `metrics`. If you record missed routes with the same text for different
routes, give each one its own text in `route`.

Verdicts on an asset from before the upgrade do not say which asset, and count by the route that they
name. When the asset has been tested again by another route, delete the old one
(`DELETE /validations/{id}`), or both count. This lists them:

```bash
export API_URL=http://localhost:8080
curl -s "$API_URL/validations" | jq -c '.validations[]?
  | select(.scope == "target" and .predicted_by == null and .replaced != true)
  | {id, path_id, source, outcome, tested_at}'
```

### A verdict on a route the engine does not list is counted apart

**Affects you if** you record red-team or BAS verdicts, and some name a route by an id that the engine did
not list at that moment: a typing error, a route that was already closed, or an engine that had just
started.

Such a verdict counted in the precision and the recall like any other, and in the calibration with
whatever score its sender wrote. What becomes of it now:

- **An id that the engine has never listed** is recorded with `"predicted_by": "sender"`, and counted in
  `metrics.unlisted` only: there is no prediction to compare it with. An engine that has no other
  verdicts, as after `perspectivegraph genverdicts`, still makes its report of these, and says that it is
  not about its own scores.
- **A route that is closed, and a test that did not get through** is counted apart too. It says that the
  fix holds, and not that the engine was wrong.
- **A route that is closed, and a test that did** counts, against the score that the route had. A tester
  often reports after the fix.
- **A test of the asset** (`"scope": "target"`) names a route only to say which asset. It counts while a
  listed route reaches that asset, and is counted apart when none does.
- **An engine that has not finished its first analysis** lists nothing yet. `POST /validations` and
  `POST /validations/import` answer 503 with `Retry-After`, and record nothing. Missed routes are taken.
  A report gets the same answer while the database cannot be read, and so does a verdict on a route that
  is not listed.

The answer to the request says which it is in a `warning`, or in `results`, and the Accuracy page says how
many are counted apart.

What to do: let whatever sends verdicts by itself send them again after a 503. A whole report can be sent
again, since each test counts once. Verdicts recorded before the upgrade do not say which they are, and
count as before. This lists the ones for which the engine had no score, mostly for that reason:

```bash
export API_URL=http://localhost:8080
curl -s "$API_URL/validations" | jq -c '.validations[]?
  | select(.path_id and .scope != "edge" and (.predicted_score // 0) == 0)
  | {id, path_id, source, outcome}'
```

Delete the mistyped ones (`DELETE /validations/{id}`), and record them again with the right id. PostgreSQL
keeps every run of a test: delete all the ids that the list has for that `path_id` and `source`, or the
run before the one you deleted counts again.

### A refuted finding is not filed on a route by guess

**Affects you if** you import red-team or BAS reports (`make import-verdicts`, `importverdicts`, or
`POST /validations/import`) whose findings name a route by its `target`.

A finding went to the most urgent route whose asset contained the name, without a word about it. So a
`refuted` finding for `cluster-admin` could take the priority away from the route to `cluster-admin
(effective)`, which nobody had tried. Now a name that is exactly the one given wins. And a finding can be
about a closed route, if the same `source` tested it before. When several routes match:

- A `confirmed` finding goes to the one that the same `source` tested before, or else to the most urgent
  one, as before. A route that another finding of the report says something else about comes last, or is
  left out if that finding gives its `pathId`.
- A `partial` one goes there too, but it takes no success back. If the source got to the end of one of
  them, the finding goes to one that it walked in part, or to no route.
- A `refuted` one goes to the one that the same `source` tested before, if that is closed by now, or if
  the last test did not get through either. So a report that is sent every week says whether a fix holds,
  and the next route to the same asset keeps its priority. Where that leaves none, or several, the
  finding goes to no route.

A `refuted` finding also needs the whole name of the asset now, and of the entry if it gives one. A part
is enough only for a closed route that the same `source` tested before. And when one report has two
attempts on the same route, one that got through and one that did not, the route works, in whatever order
they come. Before, the last one won. Only what a finding says of a `pathId` goes before what others say
by name. [Accuracy](manual/accuracy.md) has all the rules.

The command prints where each finding was filed, or why it was not, with the routes to choose from. The
answer of `POST /validations/import` has the same in `results`.

What to do: add the whole name, the entry (`from`) or the `pathId` to the refuted findings that are left
out, and import the report again. A `refuted` verdict from before the upgrade does not count as tested
before: it may have been filed by guess. And no verdict from then has the names of its route, by which a
closed one is found. So where a refuted finding is about a route that was tested before the upgrade, give
its `pathId` once.

Then look at your `refuted` verdicts (`GET /validations`): one that an earlier import filed on the wrong
route stays until you delete it (`DELETE /validations/{id}`). On PostgreSQL each import left one of its
own. This lists them all, by route and source:

```bash
export API_URL=http://localhost:8080
curl -s "$API_URL/validations" | jq -c '[.validations[]? | select(.outcome == "refuted")]
  | group_by([.path_id, .source])[] | {path_id: .[0].path_id, source: .[0].source, ids: map(.id)}'
```

### A route walked part of the way is no longer shown as proven

**Affects you if** you record outcomes as `partial`.

The list and Today showed such a route as "✓ Proven", with the words "walked this route end to end". It now
reads "Partly walked". The Accuracy page counts these outcomes in a figure of their own, so that its figures
add up to the outcomes in the list below them. The API has not changed: `partial` was already a count of its
own there, and is in neither the precision nor the recall.

What to do: nothing.

### The page of a commit has the priority from after the tests

**Affects you if** you record red-team or BAS outcomes, and read the page of a commit or the priorities of
`prVerdict`.

A path that a tester walked is P1 in the list, and one that a tester could not walk is P3. The page of a
commit gave the same path the priority from before the test. It has the one of the list now. What counts
against a commit is as it was.

What to do: nothing.

### An outcome keeps the names of its route

**Affects you if** you record red-team or BAS outcomes, or `GOVERNANCE_BACKEND=postgres`.

The list of outcomes on the Accuracy page showed a path id once the route was fixed, with no name. An
outcome now keeps the names of the assets on its route (`route_names` in `GET /validations`), and the list
shows them. It also keeps the id of the asset at the end (`asset_id`). Outcomes recorded before the
upgrade have neither, so they still show the id of the path.

What to do: nothing. With `GOVERNANCE_BACKEND=postgres`, the first start adds three columns to
`validations`. That makes the database newer than earlier releases understand, so they refuse to
start against it: to roll back, restore the backup taken before the upgrade.

### The triage order is graded without runtime alerts

**Affects you if** you record red-team or BAS verdicts, and Falco watches the assets that are tested.

A test that works sets the sensor off. The alert put the route into P1, and the verdict, recorded
afterwards, kept that priority as the prediction. So routes that nothing told apart before the test came
out as a perfect order: `priorityDiscrimination` said `discriminates`. A verdict now records the priority,
and the evidence basis, that the route has without the runtime alerts on it.

The AUC of the **Triage order** can go down with the next verdicts. Nothing changes in the list of
routes: a live alert still makes a route P1.

What to do: the verdicts recorded before the upgrade keep what they had. If tests of yours raised
alerts, read the **Triage order** of the Accuracy page as too good until you have tested those routes
again: the new verdict takes the place of the old one.

### The calibration no longer blames the kind of evidence on a few outcomes

**Affects you if** you read `calibration.diagnosis` or `brierRecalibratedByBasis`, or have applied
`recalibrationByBasis` to your scores.

With fewer than about a hundred outcomes, the report often advised a correction per evidence basis
(`per-basis recalibration (P1)`), also when the scores needed none. Below 20 outcomes the figure behind
the advice was measured on the outcomes that the correction was fitted to, and it was compared with
another kind of fit. Both are now measured alike, on outcomes they were not fitted to, and the advice
is given from 30 outcomes on, with both figures.

So `brierRecalibratedByBasis` goes up on a small store, and the diagnosis can name another cause, or
none. The scores and the bands do not change: the engine never applies a correction itself.

What to do: if you applied `recalibrationByBasis` on the strength of a few outcomes, look at the
diagnosis again, and stop when it does not say `per-basis` any more.

### The recalibration map gives a score one value

**Affects you if** you read `calibration.recalibrationMap` or `brierRecalibrated`, or have applied the map
to your scores.

Several routes often have the same score. When some of them turned out real and others not, the map could
hold that score twice, once with 0 and once with 1, or once with 0.5, by which route had been tested
first. The outcomes of one score now make one point. So the map and `brierRecalibrated` can move once,
with the upgrade, and no longer depend on the order of the tests. The engine applies neither itself.

What to do: if you apply the map, take the new one.

### `make validate-harness` records nothing when it could not measure

**Affects you if** you ran `make validate-harness`, on Linux with a firewall most of all.

The script exploits a vulnerable app and waits for its callback; no callback meant `refuted`. That was
also its answer when the app had died before the exploit, or when a firewall of your own machine had
stopped the callback of an app that is exploitable. Now a connection from the app's own network has to
arrive first, and the app has to answer the request. If not, the script says `nothing measured` and
records nothing. For that first connection it pulls the `busybox` image that `docker-compose.yml` uses.

What to do: look at the `refuted` verdicts with the source `validate-harness` (`GET /validations`). Run
the script again for the same target: a new outcome takes the place of the old one. If it now says
`nothing measured`, delete the old verdict (`DELETE /validations/{id}`), and on PostgreSQL those of
earlier runs too.

`make validate-harness-k8s` keeps to the same rule. It ended without a word when a pod or the API server
did not answer, and lost what it had measured on its other route.

### `redteam` settles a role that may pass others to one service

**Affects you if** you run `perspectivegraph redteam`, or `make redteam-aws`, on roles that hold
`iam:PassRole` under the condition `iam:PassedToService`, as AWS's own `AWSLambda_FullAccess` grants it.

Such a role came back `unsettled`, because AWS was asked without a value for that key. The technique
decides the value: it passes the role to Lambda, or to EC2. The command now asks again with it, so the
role comes back as `ESCALATES`, or as `no privesc` when the service is one that none of the techniques
uses. Conditions that turn on who asks, such as MFA or a source address, still come back `unsettled` when
they are in the role's own policies. The README said that these were taken into account.

AWS does not report the conditions of a service control policy. One that only refuses other regions, or a
session without MFA, refuses this question too, and the answer looked like a proof that the engine was
wrong. The command now marks such a role with `(refused by the organisation)`. `-compare` counts it as
unsettled where the engine says `ESCALATES`, and no longer ends with an error because of it.

What to do: run the command again on such an account, and read the new `ESCALATES` lines. With `-compare`
the engine can now disagree about such a role, because it reads the permission as if it had no condition,
and the command then exits non-zero.

### The audit log records refused changes, and AI calls that failed

**Affects you if** you keep the audit log, above all if a SIEM reads it.

A change asked for without the role `admin` left only the `api` record that every request leaves, the
same as a change that was made. So did a visitor turned away from the assistant or the merge gate. An
AI call that the provider did not answer left no record of its own, and neither did a deleted verdict.
Now:

- those refusals are `auth.deny` records, with the caller's name and role and the `reason`
  `write_forbidden`, `anonymous_ai` or `anonymous_gate`. The same one repeated within
  `AUDIT_READS_WINDOW` is counted, as a repeated read is;
- the record of an AI call has an `outcome`, `ok` or `error`;
- a deleted verdict is `validation.delete`.

What to do: a rule that fires on every `auth.deny` now fires for these refusals too. To see only wrong
credentials, select the `reason` `invalid_credential`. The manual has
[the whole list](manual/security.md#what-the-audit-log-records) of what is recorded and what is not.

### More forms of a secret are masked at ingest

**Affects you if** you feed Falco alerts or events of your own, and `SCRUB_INGEST` is on, as it is by
default.

The masking knew a few vendors' tokens, the first line of a private key, and `password=…` with double
quotes or none. The rest was stored as it came: the body of the key, a password in single quotes or in
JSON, `--password …` on a command line, a Bearer header, the password in a URL, and the newer tokens of
GitHub, GitLab and npm. Values inside a list or an object were not looked at, nor was the name of a
property, as in `"password": "…"`. All of these are now masked.

Left as they are, where a part used to be masked: the ARN of a secret, an image with its digest, and a
name that ends in `-secret`, `-token`, `-password` or `-api-key` with a version, a date or a digest
behind it, such as `rotate-secret:2024.11.03`. Behind a key such as `secret:` they are still masked.

What to do: a value stored before stays until its source reports the asset again, or `GRAPH_TTL` removes
it. If a Falco command line or an event of yours may have carried a password or a key, change that
password or key. A property of your own events whose name ends in `secret` or `token`, and that holds
only a name, needs another name (`secret_name`). The manual lists
[the forms that are known](manual/security.md#data-hygiene-a-map-of-the-attack-surface-never-a-vault-of-secrets).

### An export is refused while nothing has been analysed

**Affects you if** a job collects `GET /export/oscal` or `GET /export/ndjson`.

Before the first scan arrived, between the start of the engine and its first analysis, and for a token
whose tenant was misspelt, both exports answered 200 with a file that had no attack path in it, signed
if you sign exports. It could not be told from a clean environment. Both now answer 503, with a JSON
`error` that gives the reason and the `code` `not_analysed`. An environment that was read and has no
attack path still answers 200. If that is not an all-clear, a header
[says why](#today-gives-an-all-clear-only-after-a-search).

The files now say what they rest on: how many assets the last analysis read, and when. In OSCAL these
are the result's `assets-read` and `analysed-at`, and its `start` and each `collected` are the time of
that analysis, no longer of the request. Both answers carry the headers
`X-PerspectiveGraph-AssetsRead` and `X-PerspectiveGraph-AnalysedAt`. While replicas of the version
before still run, the number of assets can be missing.

What to do: let the job try again after a 503. If it lasts, look at the tenant your token names.

### A suppressed path is marked in the exports, and left out of the alerts and the assistant

**Affects you if** you suppress paths, and a GRC tool or a SIEM reads the exports, a chat gets the drift
alerts, or you use the AI assistant.

A suppression took a path off the board only. The OSCAL file showed it as an open risk, the SIEM feed had
no word of the decision, a drift alert named the path when it went and when it came back, and the
assistant counted it among the open ones. Now:

- in OSCAL its risk has the status `deviation-approved`, with the reason, the owner and the expiry of the
  decision. The controls the path undermines stay not satisfied;
- a SIEM record has `suppressed`, true when every path through the asset is suppressed, and
  `suppressions`, the decisions;
- a drift alert leaves out the paths that are suppressed at that moment;
- the assistant's summary and answers leave them out and say how many there are. They now also know what
  a test found on a path, and the first three fixes of the plan;
- `history { activePaths }` is new: `openPaths` without the suppressed ones.

The merge gate, the commit status and the verdict on a commit count a suppressed path, as before.

What to do: a program that reads the OSCAL file must accept a risk that is not `open`. Both files now have
the names typed as owners: check who receives them.

### The OSCAL file names fewer controls, and lists the ones it looks at

**Affects you if** a GRC tool or an auditor reads `GET /export/oscal`.

The file called a control "not satisfied" where the path was no evidence against it: System Monitoring
(SI-4) and Incident Handling (IR-4) when a runtime alert had seen an attack, and Protection of
Information at Rest (SC-28) for every path that ends in a database or a bucket, encrypted or not. These
three findings are gone. Each observation now says `EXAMINE`, because the configuration was read, and no
longer `TEST`.

With `SEED_IAM_USERS=true`, a path that starts from an IAM user counts against Account Management (AC-2)
and no longer against Boundary Protection (SC-7). The text calls the user "Credential-exposed", not
"Internet-exposed".

Each result now has `reviewed-controls`, the controls that a path can count against. The format requires
it, and a strict reader refused the file without it.

What to do: a tool that follows the findings shows those three as closed after the next export. Nothing
was repaired: note there that they rested on no evidence.

### The SIEM feed: `kev_on_path`

**Affects you if** a SIEM rule reads `kev` from `GET /export/ndjson`.

`kev` is true on the record of a known-exploited weakness only, and no alert is about a CVE. The new field
`kev_on_path` is true for every asset with such a weakness on one of its paths: the host, the container,
the database at the end.

What to do: rank alerts by `kev_on_path`.

### The AI assistant: ten questions in a row, and an answer that was cut says so

**Affects you if** you use the AI assistant, or a client of yours calls `/ai/*`.

- `AI_RATE_PER_MIN=10` refused the third question in a row. All ten may now come one after the other,
  and after that there is one more every six seconds.
- `Retry-After` on a 429 was always `1`. It is now the number of seconds until the next request
  passes, on the rest of the API and on ingestion too.
- An answer that reached a length limit (`AI_MAX_TOKENS`) came back like a complete one. It now
  carries `"truncated": true`, and the dashboard says that its end is missing.
- With a model in `ANTHROPIC_MODEL` that cannot turn thinking off, such as Opus 5.5 or later, every
  question failed with 502. It is now asked at the lowest effort. What it thinks counts against
  `AI_MAX_TOKENS`: raise it if answers come back cut. If the model used it all up before it wrote a
  word, there is no answer, and the error (502) says to raise it.
- Before the first analysis the model was told that there is no attack path, and wrote so.
  `/ai/summary` and `/ai/query` now answer 503 with the reason, as the exports do. Where the analysis
  had nothing to search for, the model is told
  [why that is not an all-clear](#today-gives-an-all-clear-only-after-a-search).
- The page said that Claude answers, whatever the model was. It names the model (`aiModel` in GraphQL).
- The dashboard's nginx gave up on `/ai/` after 60 seconds, while the engine waits 90 for the model.
  It now waits 100.

What to do: with an nginx file of your own for the dashboard, set `proxy_read_timeout 100s;` in
`location /ai/`. An ingress in front has
[a limit of its own](manual/ai-and-mcp.md#ask-your-attack-surface-ai-native---claude-or-huggingface).
If ten paid calls at once are too many, lower `AI_RATE_PER_MIN`.

### Without `AUDIT_LOG_PATH` there is no audit log

**Affects you if** `AUDIT_LOG_PATH` is empty (in the chart, `persistence.enabled` is off) and
`GOVERNANCE_BACKEND` is not `postgres`.

The manual said that the audit log is then kept in memory. It is not: nobody's reads, exports or
changes are recorded. That has not changed, but the backend now warns at its start, `audit log: off`.

What to do: to have an audit log, set `AUDIT_LOG_PATH` to a file on a volume, or
`GOVERNANCE_BACKEND=postgres`.

### `STORE_ENCRYPTION_KEY` does not encrypt the graph

**Affects you if** you rely on `STORE_ENCRYPTION_KEY` for encryption at rest.

The security page said that the key keeps a stolen volume or backup from giving away the attack map. It
encrypts the file-backed stores (suppressions, tickets, verdicts, history) and the audit log. The graph
is not encrypted by it, and with `GOVERNANCE_BACKEND=postgres` neither are those stores: there it covers
only the details of the audit records.

What to do: use the encryption of the database or of its disk, and encrypt the dumps you copy
elsewhere.

### Personal data: the audit log holds IP addresses and owners' names

**Affects you if** you copied the table of personal data from the
[threat model](THREAT-MODEL.md#what-personal-data-the-system-holds-and-where) into a record of
processing.

The table said that the audit log never holds an e-mail address or a user name. It holds the owner of
every suppression and ticket and the source of every verdict, as typed, and, with authentication on, the
IP address of every request. The table did not list the stores of suppressions, tickets and verdicts.

What to do: correct your record from the new table. Where you may have to erase a name, enter a team
as the owner.

### A team that triages needs the role `admin`, not `operator`

**Affects you if** you copied `OIDC_GROUP_ROLES` from `.env.production.example`, or gave a team the
role `operator` for its triage.

An operator reads what a viewer reads, and every change needs `admin`: suppressions, tickets, verdicts
and fix pull requests. The places where a role is chosen did not say so, and the template gave `operator`
to `pg-secops`, its example of a security team. They say it now, and the template gives that group
`admin`.

What to do: map the group that triages to `admin`, or give its people a token with that role.

### The AWS connector needs `SecurityAudit`, and reads one Region

**Affects you if** the role the connector reads with has AWS's `ViewOnlyAccess` policy in place of
`SecurityAudit`, or an account you read runs things in more than one Region.

- The runbook, `.env.example` and the help of `make validate-aws` said that either policy will do.
  `ViewOnlyAccess` does not allow `iam:GetAccountAuthorizationDetails`. Without that call no role, trust
  policy or permission is read, so every route through IAM is missing, and `lastError` in
  `GET /connectors` shows the refusal.
- The connector has always read one Region of each account, the one in `AWS_REGION`
  (`connectors.aws.region`), and IAM. No page said that what runs in the others is not in the graph. A
  list of Regions in that setting read nothing; the connector now refuses it and says so.

What to do:

- Attach `SecurityAudit` to the role, or deploy the one in
  [`deploy/aws`](manual/integrations.md#the-read-only-role), which has it.
- Send the other Regions with a job
  ([the command](manual/connect-your-own.md#more-clusters-and-more-accounts)).

### Name the cluster, the account and the scope of the dumps you send

**Affects you if** you send `kubectl` or `aws` output to the engine yourself, with the `curl` commands
the onboarding runbook had until now.

None of them said that the dump is complete, so what is gone from the cluster or the account stays in
the graph. The one for Kubernetes named neither the cluster nor its account: where the AWS connector
reads that account, the cluster's machines are in the graph twice, and no route passes from one copy
to the other. The runbook's commands now have `snapshot`, and `cluster` and `account` where they count.

What to do: take them from [the runbook](manual/onboarding.md) into your jobs. What was sent without them
stays beside the new copy: set `GRAPH_TTL` to a few scan cycles, or start from an empty graph. A route
through a new copy has a new id, so suppressions and tickets on the old one do not carry over.

### The guide's step for signed images reported every image as unsigned

**Affects you if** you copied the supply-chain step of the
[onboarding runbook](manual/onboarding.md) into a pipeline: the lines with `cosign verify "$IMG"`
and `"slsa_level": 3`.

cosign does not check a keyless signature unless it is told who signs. The guide's command did not
say it, so cosign stopped, and the script reported `signed: false` for every image, a signed one
too. The SLSA level was a fixed 3, checked by nothing. The guide now names the signer, sends a level
only when cosign accepts the attestation, and sends `null`, "not assessed", when the check itself
fails.

What to do: copy the step again, put your own signer in `SIGNER`, and send the report of each image
once more. That corrects `signed`. The level stays on the images that have it, and the dashboard goes
on showing *SLSA L3* there; an image with a new tag starts without it.

### Restoring a database: neither recipe ended with a backend that works

**Affects you if** you copied the restore steps of the runbook, or those for CloudNativePG, into a
recovery plan of your own.

The runbook restored with `--no-owner`. That gives every table to whoever runs the command, and a
backend with a role of its own is then refused its tables. The steps for CloudNativePG ended with the
data in a second cluster that no backend used. Both now go on until the backend runs on the restored data.

What to do: take the new steps ([a database of your own](OPERATIONS.md#4-backup--restore-the-graph-is-sensitive-data),
[CloudNativePG](manual/kubernetes.md#a-production-database-cloudnativepg)), and try them once before you
need them.

### `make down` keeps the data, `make down-data` deletes it

**Affects you if** you ran `make demo` and then `make down`, and use the same clone for your own
account.

The README said that `make down` removes everything. It removes the containers and keeps the two
volumes, with the graph and the triage in them. The next start took them up again, so the sample's
routes were listed beside your own.

What to do: run `make down-data` before you connect the account. It is new, says what it deletes and
asks first. `make down` works as before.

### A fix may change a default in a minor or a patch release

**Affects you if** you approve an upgrade by its version number.

[API stability](API-STABILITY.md) and [SUPPORT](../SUPPORT.md) said that a changed default waits
for a major release, and that there is nothing to run between versions. Some patch releases did
otherwise: 1.39.2 stopped accepting the older form of the ingest signature, and 1.39.4 asked for
`seal-stores` where stores were written before their key. Both pages now name the exception: a fix
for a security problem, or for one that loses data, may change a default, or refuse something that
was accepted before, in a minor or a patch release.

What to do: before you upgrade, read this file for every version after the one you run, patch
releases included. Each such change has a section here.

---

## 1.44.1

### The merge gate: more of what a plan's Elastic IPs and network interfaces reach

**Affects you if** the gate reads Terraform plans with Elastic IPs or network interfaces, above
all ones that reach an instance the plan does not manage.

The reader missed some of the routes these open, and a plan that opened one could pass:

- more of how a plan's Elastic IPs and network interfaces reach its instances is read as the
  plan leaves them;
- an Elastic IP or a network interface of the plan that reaches an instance the plan does not
  manage can be listed as outside the plan, and so can a network interface the plan manages that
  has a public or IPv6 address and that it attaches to no instance;
- a network interface the plan manages that was there before the plan, attached to one of its
  instances where the internet may reach it, can be listed as outside the plan too: an address
  bound to it outside the plan does not show in the plan, and a data source read while planning
  shows it;
- an attachment of a network interface that the plan does not settle - one written with
  `count.index`, say - is listed as known only after apply whatever addresses the interface has;
- what lies outside the plan can be listed again where the plan changes what lies beyond the
  instance a route through it reaches - what that instance's role may do, say - though the route
  itself is as it was.

A plan that passed can now block, or come back `unknown`.

The advice an `unknown` verdict gives goes by what it lists. It named `aws-region` for all of it,
though a live read settles neither a network interface the plan does not describe nor an instance
outside the plan, and named it where the account had been read already. It now names
`aws-region` only where a live read can settle something listed and the run did not read the
account, and, for the rest, the configuration or a check by hand. Server mode, which reads no
account, sends to local mode for it. The GitHub Action, whose summary said of every such verdict
that the estate had been read only in part, now says what is not known and prints the advice;
`gate -json` carries it as `advice`.

What to do: nothing, if `unknown` failing the build is what you want. Otherwise settle what the
verdict lists as [the manual](manual/ci-gate.md#the-merge-gate-github-action-cli-and-trivy-plugin)
says, or set `allow-unknown`.

### The merge gate: what a plan uses and another configuration manages

**Affects you if** the gate reads Terraform plans - above all plans whose resources use something the
plan does not hold (a security group, a route table, a network ACL, a load balancer, an API, a role,
a policy, a function or a bucket that another configuration, or the console, manages), or made with
`-target`, but also plans that hold everything, as the list below says - or if it runs in server mode
or with an `estate` file, whatever the report.

The reader took much of what a plan names and does not hold for nothing: a security group without
rules, a route table without routes, a role that may do nothing. A plan that opened a route through
one could pass. The gate now judges the change a second time with each of these taken for the most
it could be, and a route that opens only then makes the run `unknown`: what the route rests on is
listed as outside the plan. It never blocks on one.
[The manual](manual/ci-gate.md#the-merge-gate-github-action-cli-and-trivy-plugin) says what is judged
so, and what settles it.

More of what the plan does hold is read as it will be, too:

- **Network**: a VPC's default security group, main route table and default network ACL, whether the
  plan adopts them, names them through the VPC, or takes them out of the configuration, which leaves
  them as they are; the table and the ACL a subnet falls back to when it loses its own, or the plan
  destroys it, for IPv4 and for IPv6 each; an ACL the plan holds in part, where an entry it does not
  hold may come before one that denies, or before one the plan gives another number; a subnet the
  configuration also reads as a data source; the entries of a managed prefix list, and one the plan
  adds to a list it does not hold.
- **Load balancers and ECS services**: a target registered by any private address of an instance, in
  the target group's own VPC where two use the same addresses; an ECS service in `bridge` or `host`
  mode that a load balancer or a Cloud Map service leads to, and one that names no security group,
  which gets its VPC's default one; and the task definition revision a service runs. Where the plan
  registers a revision and leaves the service on the one it has, the new one's role is no longer read
  as the service's: a route through it is `unknown`. A revision the plan does not hold is still read
  with the role of the one the state holds, and can now be listed as outside the plan.
- **APIs and functions**: a function URL created with `authorization_type = "NONE"`, which the AWS
  provider opens to everyone by itself; each of a function's URLs; functions of one name in more than
  one Region; a REST API whose resource policy is removed; the function an integration names through a
  stage variable; the ECS services behind a private integration with Cloud Map; the functions and load
  balancers an OpenAPI document names, also one given by `aws_api_gateway_rest_api_put`; the function a
  new API calls, where the plan does not say its Region, which the provider takes from a variable or
  from the environment; a permission that lets an API call a function, where no route the plan holds is
  known to lead there; and what an API goes on serving: AWS serves it as last deployed, so a route the
  plan takes away, or puts behind an authorizer, stays open until the API is deployed again.
- **Identity**: an inline policy the plan edits or deletes; the managed policies a role's state shows
  it has; the role of an instance profile read as a data source, or given by a launch template; a role
  under a path, named by its name; a permissions boundary, an inline denial, or a policy of the
  configuration's own that denies, taken off a role the plan holds, to which a policy it does not hold
  is attached; `AdministratorAccess`, `PowerUserAccess` and `IAMFullAccess` in the `aws-us-gov` and
  `aws-cn` partitions; `AWSDenyAll`, which takes everything away. A trust or a bucket policy that lets
  in one session of a role (`arn:aws:sts::111122223333:assumed-role/ROLE/SESSION`) is no longer read as
  letting in nobody: who can take that session is not the plan's to say, so it can be listed.
- **Buckets**: a policy, or ACL grants, from elsewhere that the bucket's state shows, whatever the plan
  changes - Block Public Access taken off, or the bucket tagged as one to protect - and the bucket's
  own `acl` and `grant` arguments.
- **The plan as a whole**: what `-target` leaves out, and what a `removed` block takes out of the
  state, is read as it is, not as gone; what a replacement leaves behind is not read in the resource's
  place. A plan Terraform stopped making on an error is refused: the gate reports an error, and server
  mode answers 400. A plan is judged in the account its own resources are in, by their ARNs or by their
  provider, not in the one its policies name most, or the estate holds most of; where `aws-region` read
  another account, the run is `unknown` and says so. Where a plan holds only what others are reached
  through - a route, a rule of somebody else's group - and something of it is listed, the `unknown`
  says what; and of one that holds nothing the gate places in the graph it says that, and no longer
  that the report never reached the engine.
- **With `aws-region`**: what the plan adds to, or takes away from, a security group, a route table, a
  network ACL, a load balancer or an API the account holds counts for what the plan holds as well. A
  plan that takes away what let the internet in - a rule, a route, a network ACL entry, a load
  balancer's only listener, the only open route of an API the plan also deploys, or whose stage deploys
  by itself - and gives more to what sat behind it is no longer blocked for it, nor, with or without
  the account, where the group or the table still shows the rule or the route. One that takes away a
  target, a target group or a listener rule, a rule that lets in another group, or one of several open
  routes of an API still can be. A plan that names no account is read as one of the account read,
  though an `estate` file given beside it is mostly about another. And what the plan uses in another
  Region than the one read is judged as without a live read.
- **With an `estate` file, or in server mode**: an asset the estate says is open is no longer read as
  closed for what the plan holds of it, and one the estate does not hold is judged by the plan. What a
  role may do is taken from the estate where it holds the role's policies, and not where it only names
  the role, as a list of roles from Cloud Custodian does.
- **Whatever the report**: a route the change opens between assets it does not describe - a role let
  into an EKS cluster, both of them the estate's - blocks: it came back `unknown`, which
  `allow-unknown` passes. And a run with a route in it that `max-critical` lets through names the
  route, also where it is `unknown` for something else: it said that the change opened none.
- **In local mode**: a plan that leads a load balancer to an instance or a function it does not hold
  no longer ends in an error that asks for a missing scan. It is judged like the rest.
- **In server mode**: the engine's graph can hold a link to an asset it does not hold itself, such as
  one that only an event you posted names. Where the change makes such a link matter, a run that finds
  no route is `unknown`, and says which link. And the command line refuses `-aws-region`, `-aws-role`,
  `-estate` and `-reports`, which only local mode reads and which were ignored, as it already refused
  `-base-reports`; the GitHub Action leaves them out, and warns.
- **With `attribution: commit`, in local mode**: a route a plan opens by changing something already
  there - a rule added to the group of a running instance - blocks; it came back `unknown`.

A plan that passed can now block, or come back `unknown`. One that blocked can pass, or come back
`unknown`, where the route went through something the plan leaves as it was, or does not hold.

What to do:

- Nothing, if `unknown` failing the build is what you want. Otherwise settle what the verdict lists:
  `aws-region` settles most of it. Or set `allow-unknown`.
- Collect an `estate` file again, and let the engine's AWS connector run once: one collected before
  1.44.1 does not say of which roles it holds the policies, so what they may do stays `unknown`.
- Take local mode's flags out of a command that runs in server mode.

### The AWS connector: a feed read in part says so

**Affects you if** the AWS connector, or the merge gate with `aws-region`, runs with a role narrower
than `SecurityAudit`: one without `iam:ListInstanceProfiles`, the `ecs` or `elasticloadbalancing`
reads, or `lambda:ListTags`.

Where the connector could not read the instance profiles, the ECS services or the load balancers, it
logged a warning at most and took the rest for all there was, so what an earlier read had found of
them was retracted from the graph as if it were gone. Where it could not read a function's tags it
said nothing, and a function a tag marks as one to protect was not marked. It still publishes the
rest, and now reports the error: `GET /connectors` shows it in `lastError`, the run counts as `error`
in `perspectivegraph_connector_runs_total`, for which the bundled Prometheus rules have an alert, and
nothing that feed no longer lists is retracted until it is read in full. The merge gate with
`aws-region` says it too: whatever the report - a plan, a scan, manifests - a run that finds no route
is then `unknown`.

An EKS cluster whose access entries cannot be read no longer costs what the others hold: the rest are
read, and the failure is reported the same way. So is one to read EKS Pod Identity, but for a role
that is not given the two permissions it takes, `eks:ListPodIdentityAssociations` and
`eks:DescribePodIdentityAssociation`: `SecurityAudit` has them only since November 2026, so that stays
a warning in the log.

What to do: give the role the permission the error names; all are inside `SecurityAudit`.

### The graph: more of what a load balancer or an API leads to

**Affects you if** the AWS connector reads load balancers, API Gateway APIs or ECS services, or you
send the engine the feeds that describe them.

These led nowhere in the graph, or to the wrong place, and now lead to what they reach, so a route
through one can appear:

- a target group of type `ip` that names an instance by a private address other than its first; and,
  where two VPCs use the same addresses, the instance of the target group's own;
- an ECS service in `bridge` or `host` mode that a load balancer or a Cloud Map service leads to, which
  was not in the graph;
- an HTTP API's private integration with a Cloud Map service: it leads to the ECS services registered
  there;
- an API's integration that names a function through a stage variable: it leads to the one each stage
  names.

An ECS service that names no security group was read as reached by nothing. It is now read as in its
VPC's default group, where ECS puts it.

A container's addresses are not the instance's: what names another address of a Kubernetes node, or
the interface of an ECS task, still leads to no instance.

What to do: nothing.

---

## 1.44.0

### Plain tables are the default, and Apache AGE is deprecated

**Affects you if** you keep the graph in Apache AGE - every install from before 1.43.0, and
one since whose PostgreSQL has the extension - or you start a new install.

Plain PostgreSQL tables are the graph's default store, and Apache AGE is deprecated: it stays
supported through 1.x, and 2.0.0 removes it ([ADR 0001](adr/0001-graph-storage.md)).
`GRAPH_STORE` (Helm: `graph.store`) keeps its values and its default, `auto`, but `auto` now
goes by where the install's graphs are rather than by whether the extension is installed. The
backend logs what it picked and why, in the `graph core:` line at startup.

- **An install whose graph is in AGE carries on there.** Nothing to do at the upgrade: no
  tenant starts on an empty graph, and nothing stops. It says so, though: a warning at every
  start, `perspectivegraph_graph_store_info{backend="apache-age"}` on `/metrics`, and the
  shipped rule `PerspectiveGraphApacheAGEDeprecated`, at severity `info`
  ([deploy/observability](../deploy/observability)).
- **A new install keeps its graph in plain tables**, even where AGE is installed - the
  bundled database and CloudNativePG included. Both still run the image with AGE, which a
  graph kept there needs, and the bundled database's init script still makes an empty AGE
  graph, which such an install leaves empty.
- **So does an install whose AGE graphs hold no node yet.** With several replicas, upgrade
  one like that while nothing is being ingested: until every replica runs 1.44.0, the older
  ones write to AGE, and a backend that then finds graphs in both stores refuses to start.
- **`auto` decides for the whole install, not tenant by tenant.** While AGE holds any
  tenant's graph and the plain tables none, every tenant is on AGE, a new one included.
- **Graphs in both stores stop the backend**, as a graph both held already did: set
  `GRAPH_STORE=tables` to run on the plain tables, or `GRAPH_STORE=age` to run on AGE. The
  message names the graphs each store holds.
- **`ANALYZER_DB_PATHS` goes with AGE.** Unset it before you move: with the graph in plain
  tables the backend refuses to start with it set, as before.

Move before 2.0.0. With every replica stopped, copy the graphs, as
[The graph in plain tables](#the-graph-in-plain-tables) describes:

```bash
perspectivegraph copy-graph -all -dry-run
perspectivegraph copy-graph -all
```

With compose, run each as `docker compose --profile app run --rm backend copy-graph -all`,
the dry run with `-dry-run` added. Then start the backend with `GRAPH_STORE=tables`, set by
name: with the AGE graph and its copy both in the database, `auto` refuses to start. The
warning and the alert stop once no replica keeps the graph in AGE, and the AGE graph stays
as it was, the way back, until you drop it.

### The merge gate: an Elastic IP on any of an instance's network interfaces

**Affects you if** the gate reads Terraform plans with instances that have network interfaces
besides the one AWS creates with them - attached by an `aws_network_interface_attachment` or by an
`aws_network_interface`'s `attachment` block, or created apart and launched with the instance
(`network_interface`, `primary_network_interface`) - or that bind an Elastic IP to a network
interface (`aws_eip`'s `network_interface`, `aws_eip_association`'s `network_interface_id`),
whether the plan describes the interface or not.

The reader read only the interface AWS creates with an instance:

- an Elastic IP bound to an interface attached to an instance was not reached through that
  interface: it gave the instance no public address, or one reached through the groups of the
  interface AWS creates with the instance, so a plan that opened a route through it could pass,
  and one that opened none could block. The instance now has the address, reached through that
  interface's subnet and security groups, as AWS reaches it;
- an instance the plan launches with interfaces created apart from it names no security group of
  its own - the provider refuses them beside such interfaces - so 1.43.3 and 1.43.4 listed its
  groups in `incomplete`, and earlier releases read it as in no group, so that a route through it
  went unseen. It is now judged by those interfaces' subnet and groups, read together as its own,
  with the address an Elastic IP bound to one of them gives it; launched with interfaces in more
  than one subnet, by their groups alone;
- an Elastic IP bound to an interface the plan does not describe, and an instance the plan launches
  with one, can be listed as outside the plan, with or without `aws-region`; and so can an
  Elastic IP bound to an interface attached to an instance the plan does not manage, or forgets
  with a `removed` block. An attachment the plan does not settle - written by `count.index` among
  several, say - is listed in `incomplete` where it may attach the interface an Elastic IP is
  bound to.

A plan that passed can now block, or come back `unknown`; one that blocked, or came back
`unknown`, can pass.

What to do: nothing, if `unknown` failing the build is what you want. Otherwise describe the
interface with an `aws_network_interface` data source read while planning, in the plan that
manages the instance it is attached to; name the security groups of each interface
the plan creates; and write each attachment's interface and instance, and each interface an
instance is launched with, so that the plan says which they are, not by `count.index` or
`each.key` among several; or set `allow-unknown`.

### The merge gate: the security groups and IPv6 addresses of an instance's network interfaces

**Affects you if** the gate reads Terraform plans that add a security group to a network interface
with an `aws_network_interface_sg_attachment`, or change the groups of an interface an instance
was launched with; that give an IPv6 address to a network interface attached to an instance -
`ipv6_address_count`, `ipv6_addresses`, `ipv6_address_list`, `ipv6_prefixes` or
`ipv6_prefix_count` on an `aws_network_interface`, or a subnet that gives one on creation
(`assign_ipv6_address_on_creation`); or that read an interface's public address from an
`aws_network_interface` data source.

The reader read none of them:

- a security group an `aws_network_interface_sg_attachment` adds to an instance's network
  interface was not among the groups the instance is reached through, and a plan that opened a
  route through it could pass. It now is, for the interface AWS creates with the instance and for
  any other attached to it, reached from the internet and from other instances. An attachment the
  plan does not settle - one that
  names its interface by `count.index` among several instances, say - is listed in `incomplete`;
  one that adds a group to an interface the plan does not describe, or to one attached to an
  instance the plan does not manage, can be listed as outside the plan;
- an IPv6 address of an interface attached to an instance gave the instance no address, and a plan
  that opened a route through it could pass. The instance now has the address, reached through
  that interface's subnet and security groups. An interface the plan creates asking for none has
  the one its subnet gives on creation, as an instance does. An interface whose IPv6 settings are
  known only after apply is listed in `incomplete`, and so is an attachment the plan does not
  settle where it may attach an interface with an IPv6 address; one attached to an instance the
  plan does not manage can be listed as outside the plan;
- the public address an `aws_network_interface` data source shows of an interface attached to an
  instance gave the instance no address; it now does, reached through that interface's subnet and
  security groups, and one the plan attaches to an instance it does not manage can be listed as
  outside the plan;
- an instance the plan launches with interfaces created apart from it read as taking an IPv6
  address from a subnet it does not name; it now has the addresses of those interfaces, and no
  other;
- the security groups and IPv6 addresses a plan gives the interface an instance in the account was
  launched with were not read - the provider reads back on the instance what they were. They now
  are, and groups known only after apply, or none, are listed in `incomplete`;
- an interface the plan does not describe and attaches to an instance, one it manages or not, can
  be listed as outside the plan, with or without `aws-region`: the addresses it gives the instance
  are not in the plan. It can be listed again where the plan changes the rules of a security group
  added to it, and an Elastic IP bound to it reaches the instance through the groups added to it.

A plan that passed can now block, or come back `unknown`.

What to do: nothing, if `unknown` failing the build is what you want. Otherwise describe the
interface with an `aws_network_interface` data source read while planning, in the plan that
manages the instance it is attached to, and write each attachment's interface and
instance so that the plan says which they are, not by `count.index` or `each.key` among several;
or set `allow-unknown`.

### Network data: an instance's network interfaces with their security groups

**Affects you if** you post cloudnet bundles whose instances list their `NetworkInterfaces` with
their `Groups`, as `describe-instances` returns them. The AWS connector sends none, and is
unchanged.

An interface listed with its groups is now reached on its own: through its `SubnetId` and its
groups, on its own addresses (`Association.PublicIp`, `Ipv6Addresses`), with its
`PrivateIpAddress` saying they were read. Its groups are the instance's too, for reachability
between instances. Before, its addresses were the instance's, reached through the instance's
groups alone. An instance with an interface in groups of its own can now be exposed where it was
not, or the other way round, and reach other instances, or be reached by them, through that
interface's groups.

---

## 1.43.4

### The merge gate: a list the provider plans as it was is known only after apply

**Affects you if** the gate reads Terraform plans that change resources in place and write one
of their lists - an instance's security groups, a security group's or network ACL's rules, a
route table's routes, the subnets a network ACL covers, a role's managed policies, a load
balancer's subnets or security groups - from a value known only after apply as a whole: a `for`
expression over a list that is, `concat` with one, a conditional whose results differ in length,
a data source read at apply. Or that write a VPC's default network ACL's entries in a `dynamic`
block whose `for_each` is known only after apply.

The AWS provider plans such a list, where the plan changes its resource in place, as the one the
resource has, and does not mark it known only after apply. Terraform plans the resource again on
apply, with the value known, and where the list would change it stops on that resource ("Provider
produced inconsistent final plan"): the list changes when the apply is run again, from a new
plan. The reader took the list as planned, and a plan that led to such a change could pass: one
that put an administrator's instance in a group open to SSH, for one. Such a list is now read as
one known only after apply: worked out from what it is written
from where the reader can follow that, listed in `incomplete` where it cannot, and, for the
subnets an ACL that lets nothing in covers, read as the fewest it could cover. A list on a
resource where the plan changes nothing else keeps what it has, since Terraform does not apply
the resource, and one on a resource the plan creates or replaces is planned as known only after
apply already: both read as before. The first changes only with the next plan, which shows the
change: a route through it passes only where that plan is not gated.

The reader tells such a list by what it is written from, which it follows through the plan's
resources, data sources, variables, module calls and outputs, and `for_each`. A local value is not
in the plan: a list written from one is read as planned where the plan says each value its
changes are built from is known - Terraform says which they are, from 1.2 on, in
`relevant_attributes` - and as known only after apply otherwise.

A default network ACL's entries written in a `dynamic` block were read as none, the ACL letting
nothing in. They are listed in `incomplete` now.

A plan that passed can now block, or come back `unknown`.

What to do: nothing, if `unknown` failing the build is what you want. Otherwise write the list
from values the plan knows - a data source that `depends_on` what the plan changes is read at
apply - or set `allow-unknown`. A role's inline policies written in a `dynamic` block are still
read as the plan holds them: the provider plans them, in place, as the ones the role has, and
nothing in the plan tells them apart. Write them as `aws_iam_role_policy` resources, as the
provider asks: `inline_policy` is deprecated.

### The merge gate: an Elastic IP on an instance's network interface, and tags the provider adds on apply

**Affects you if** the gate reads Terraform plans that bind an Elastic IP to an instance through
its network interface - `aws_eip`'s `network_interface`, or `aws_eip_association`'s
`network_interface_id` - or whose provider writes `default_tags` from anything but constants and
the root module's variables: an attribute of a resource or a data source, a local value, a
function such as `timestamp()`, or the variables of a module that configures its own provider.

The reader missed both, and a plan that opened a route through one could pass:

- an Elastic IP bound to the network interface AWS creates with an instance
  (`primary_network_interface_id`) gave the instance no public address. It now gives it one, as
  an Elastic IP bound to the instance does, whether the interface exists or is created on apply;
  one bound to an interface the plan does not settle is listed in `incomplete`;
- the tags a provider adds through `default_tags` written from a value it may know only on apply
  were read as none where the resource's own tags were all known - a resource with no tags of its
  own, for one. The provider adds them on apply, and the plan holds `tags_all` as known only after
  apply: the tags are now listed in `incomplete`. Written from the root module's variables alone,
  which Terraform knows while planning, they are read as before.

Terraform writes a map with a reference in it as its references alone, without the constants
beside them: a tag that marks a crown jewel, written as a constant in such a `default_tags`, is
not in the plan, and cannot be read.

A plan that passed can now block, or come back `unknown`.

What to do: nothing, if `unknown` failing the build is what you want. Otherwise write a provider's
`default_tags` from constants and the root module's variables alone - a tag whose value the plan
creates can go on the resources themselves - or set `allow-unknown`.

### Go 1.27.5 and NATS 2.15.4

**Affects you if** you run the single-VM recipe (`make prod-init`), whose Caddy is compiled on
your host, or deploy the Helm chart with its own NATS (`nats.enabled`, the default), whose image
changes. The engine's images and binaries are built with Go 1.27.5 as well, and need only the
usual upgrade.

Go 1.27.4's standard library carries six advisories that Go 1.27.5 fixes, and `govulncheck`
traces calls from the engine into each of them:

- GO-2026-7037 (CVE-2026-97048): a `Content-Type` or `Content-Disposition` header with many
  unused RFC 2231 continuation parameters makes media-type parsing allocate excessively, in
  `net/http` form parsing, `httputil.ReverseProxy` and `mime/multipart`;
- GO-2026-7039 (CVE-2026-97049): a small field or file name in a long `Content-Disposition` value
  kept the whole header in memory, while only the name counted against `mime/multipart`'s limits;
- GO-2026-7038 (CVE-2026-97050): `encoding/json` could build a large number of error values while
  decoding a crafted input, at a cost out of proportion to its size;
- GO-2026-7049 (CVE-2026-97053): a `net/http` client sending a plain HTTP request through an
  `https://` proxy pooled the proxy's connection under the target's address, so a later HTTPS
  request to that target went to the proxy, which could read it;
- GO-2026-7051 (CVE-2026-97044): converting a long, invalid Unicode hostname to ASCII cost
  excessive CPU, as DNS label lengths were not checked first;
- GO-2026-7052 (CVE-2026-97047): a backend returning a very large number of trailers cost a
  `ReverseProxy` excessive CPU, in the server's trailer deduplication.

The single-VM recipe's Caddy is compiled with the same Go, and two of its dependencies change
for advisories `govulncheck` also traces calls to; two dozen others move with them:

- `golang.org/x/net` goes to v0.64.0, which fixes GO-2026-7051 in its own copy of the IDNA code;
- `go-jose` v3 leaves the build. Caddy reached it through smallstep's PKI libraries, and no v3
  release fixes four advisories against it: a crafted RSA key in a JWK costs excessive CPU
  (GO-2026-6810), deeply nested JSON exhausts the stack (GO-2026-6812, GO-2026-6813), and
  decrypting untrusted input with one of the AES-CBC-HMAC algorithms can panic (GO-2026-6811,
  GO-2026-6813). Two days after 2.11.9, Caddy's main branch moved to smallstep versions built on
  `go-jose` v4, changing no code, only its `go.mod` and `go.sum`; the recipe takes the same
  versions under Caddy 2.11.9.

The chart deploys upstream's NATS image, pinned by digest: the `nats-server` in
`nats:2.15.3-scratch` is built with Go 1.27.4, the one in `nats:2.15.4-scratch` with Go 1.27.5.
The bus inside the engine, which compose and the single VM run, moves to nats-server 2.15.4 as
well, compiled into the engine with Go 1.27.5. The authorization fixes 2.15.4 also carries, in
subscription permissions and operator-mode JWTs, concern features that bus does not use: it
listens on no port and has no users.

What to do: upgrade as usual.

On the chart, `helm upgrade` restarts NATS on the new image; with `nats.persistence` on, as by
default, its streams stay on its volume. A `nats.image` you set yourself, a mirror say, is kept:
move it to `nats:2.15.4-scratch@sha256:0991889c3f87631b510ecdf0cd0a93cc119bd4107c07f992419a1bd9349c6f7f`.
`helm upgrade --reuse-values` keeps the old chart's image as well: pass your values files again,
or use `--reset-then-reuse-values` (Helm 3.14 and later). A NATS of your own
(`nats.enabled: false`, as `values-ha.yaml` sets) is yours to update; nats-server 2.15.4 and
2.14.11 are built with Go 1.27.5. To see what the chart's NATS runs:

```bash
kubectl get pods -l app.kubernetes.io/component=nats -o jsonpath='{.items[*].spec.containers[*].image}'
```

It names `nats:2.15.4-scratch` once NATS has restarted.

On the single VM, upgrade as [the recipe describes](manual/single-vm.md#upgrade): `make prod-init`
rebuilds Caddy's image, and `docker compose up -d` on its own keeps the old one running. To see
what the running Caddy was built with:

```bash
docker compose exec caddy caddy build-info | grep -E '^go[[:space:]]|go-jose'
```

Once the upgrade is done, the lines name `go1.27.5` and `go-jose/v4` alone.

---

## 1.43.3

### The merge gate: what AWS and the provider add on apply is read

**Affects you if** the gate reads Terraform plans that launch EC2 instances with no security
group or in subnets that give IPv6 addresses on creation, tag resources through the provider's
`default_tags`, set an S3 bucket ACL through `access_control_policy` or as
`authenticated-read`, or map a load balancer that exists to its subnets in a `dynamic`
`subnet_mapping` block.

The reader missed each of these, and a plan that opened a route through one could pass:

- an instance launched in no security group was read as in none, open to nothing. AWS puts it
  in its VPC's default group, which the plan does not describe: its groups are now listed in
  `incomplete`;
- an instance launched in a subnet with `assign_ipv6_address_on_creation` was read as having no
  IPv6 address, and a group open to `::/0` reached nothing. AWS gives it one, and it now has
  one - as has one launched in a subnet whose setting is known only after apply, or that the
  plan does not describe;
- a tag the provider adds through `default_tags` was not read, so a resource tagged a crown
  jewel only there was not one. The plan holds it in `tags_all`, which is now read. Where
  `tags_all` is known only after apply and the provider writes `default_tags` other than as a
  constant, the tags are listed in `incomplete`, unless the resource's own tags are all known;
- the grants of an `aws_s3_bucket_acl`'s `access_control_policy` were not read, nor the canned
  `authenticated-read`: a bucket opened to everyone, or to any AWS account, through them was not
  public. Both are read now, and grants written in a `dynamic` block whose `for_each` is known
  only after apply are listed in `incomplete`;
- a load balancer the plan changes in place, its `subnet_mapping` written in a `dynamic` block
  whose `for_each` is known only after apply, was read in the subnets it had. The provider plans
  that mapping as the one the load balancer has, and marks only the `subnets` it derives from it
  as known only after apply. Terraform refuses to apply such a plan where the mapping changes
  ("Provider produced inconsistent final plan"), so the route opens only when a new plan, one the
  gate has not read, is applied. Its subnets are now listed in `incomplete`.

A plan that passed can now block, or come back `unknown`.

What to do: nothing, if `unknown` failing the build is what you want. Otherwise name an
instance's groups in `vpc_security_group_ids`, write a load balancer's mapping from a `for_each`
the plan knows, or set `allow-unknown`.

---

## 1.43.2

### GraphQL: a query is read one way, and held to one budget

**Affects you if** a client sends GraphQL queries other than as a POST with a JSON body and
`Content-Type: application/json`, or as a GET with the query in the URL: as an
`application/graphql` body, as a form, as JSON sent as `text/plain` or with no content type,
or in the URL of a POST.

The GraphQL handler, graphql-go/handler, ran a query sent any of those ways, but the guard that
refuses one too deep, too costly or asking for the schema read the JSON body alone. A query sent
the other ways ran unmeasured, whatever its cost, and with `GRAPHQL_INTROSPECTION` off the
schema could still be read. The handler is gone: the API reads the request itself, once, and
the guard and the executor both take the query from that one reading. It reads what the
GraphQL-over-HTTP specification asks a server to read - a GET with `query`, `variables` and
`operationName` in the URL, each at most once, and a POST whose body is a JSON object sent as
`application/json` - and refuses the rest before reading it:

| Request | Answer |
|---|---|
| A body sent as `application/graphql`, as a form, as `text/plain`, with no content type, or as JSON in a charset other than UTF-8 | 415 |
| A POST that also has `query` in its URL, a GET naming a parameter twice, a request without a query, a body that is not one JSON object, `variables` that are not an object | 400 |
| A method other than GET and POST | 405, with `Allow: GET, POST` |
| A query string longer than the 256 KiB a body may carry | 414 |

A query within budget comes back as before: 200, the same JSON, `errors` in the body.
`variables` may still be a string holding a JSON object, as the handler took it.

The GraphiQL playground, served while the API is open, loads GraphiQL 4.1.2 and React 18.3.1
from jsDelivr at pinned versions, each file checked by the browser against its hash
(Subresource Integrity), under a Content-Security-Policy that lets the page run those files
alone; the handler's page loaded GraphiQL 0.11.11 and React 15.4.2 with no check. A link's
`query` and `variables` open in the editor - in a tab of their own, beside the tabs the browser
has saved - and are run from it, not by the server as the page loads.

The dashboard's "GraphQL playground" link opens that page through the dashboard's nginx, which
added its own Content-Security-Policy to `/graphql` as to every page it serves. A browser
enforces every policy it gets, and the dashboard's refused the playground's files: the page
stayed at "Loading GraphiQL...", as the handler's page, whose files came from the CDN too, did
before it. The dashboard's nginx - the image's and the chart's - now adds no policy there:
`/graphql` keeps `X-Content-Type-Options` and `X-Frame-Options`, and the page runs under the
API's policy alone.

What to do: if a client of yours sends its queries one of the refused ways, send them as JSON
with `Content-Type: application/json` - `curl` needs `-H 'Content-Type: application/json'`
beside `-d`. The dashboard, the CLI, the GitHub Action, the MCP server and the Postman
collection send JSON already. A proxy of yours that adds a Content-Security-Policy to every
path does to the playground what the dashboard's did: leave `/graphql` out of it.

### The audit log on file names the records it could not write

**Affects you if** the audit log is a file (`AUDIT_LOG_PATH`) - not the database.

A write that failed - a full disk, an I/O error - lost its record without a word, and could
leave half a line behind it: the chain then ended there, every later record was refused, and
the log stayed broken until it was repaired by hand. A record whose detail could not be stored
was lost too. Now a failed write is cut back from the file, so the chain stays whole; the next
record that is written is preceded by one of action `audit.gap`, with `records_lost` and
`first_lost_at`, so that the chain itself says what it is missing; and a record whose detail
cannot be stored keeps its place with the detail replaced. Each lost or replaced record counts
in `perspectivegraph_audit_write_failures_total{backend,outcome}`, for the file and the
database alike, and `deploy/observability/prometheus-alerts.yaml` has an alert on it.

What to do: if you load the alerts from `deploy/observability/`, load them again to get
`PerspectiveGraphAuditWriteFailures`, and treat it as an incident:
[OPERATIONS.md](OPERATIONS.md#when-the-log-cannot-write).

### The merge gate: more values known only after apply are unknown, not clean

**Affects you if** the gate reads Terraform plans in which a value it needs is known only
after apply and written from references - a route table's `route`, an ECS service's
`network_configuration`, `load_balancer` or `assign_public_ip`, a listener's `default_action`,
a target group's `target_type`, an S3 bucket's canned `acl`, an API Gateway method's or
integration's `http_method`, an integration's type or a stage's name - or in which a name
written as a literal - the instance profile of an instance, the role of a profile or an
attachment, the function a URL, a permission, an integration or a target names - matches none
of the plan's resources while one of that type has its name known only after apply.

The reader took each such value as absent - a route table with no routes, a service with no
network of its own, a listener with no action - or the literal as naming a resource outside the
plan, and a route through it went unseen: a plan that opened one could pass. A test now makes
each value of the gate's test plans unknown in turn, and found these. Each is now listed in
`incomplete`, and a run that finds no route through the rest of the plan is `unknown` (exit 2)
instead of `pass`. An instance whose `associate_public_ip_address`, or whose subnet's
`map_public_ip_on_launch`, is known only after apply is judged by its security groups alone, as
one in a subnet the plan does not describe: a plan that passed can now block.

The same held of what a `dynamic` block writes, which the plan's configuration leaves out with
what it is written from. A field of one known only after apply - the gateway of a route, the
addresses of a security group's ingress rule or of a network ACL's entry, the security groups
and subnets of an ECS service, the target groups a listener weighs - was taken for one the
provider leaves empty; a listener's actions, or an ECS service's network or load balancers,
known only after apply whole, for none. Each is now listed in `incomplete` too. What the plan
cannot tell apart stays as it was: a route table's routes, a security group's or network ACL's
rules, or a role's inline policies, written in a `dynamic` block whose `for_each` is known only
after apply, look in the plan like the ones AWS fills in otherwise, and are read as none.

What to do: nothing, if `unknown` failing the build is what you want. A plan that now comes back
`unknown` names the values it could not settle: create what they refer to in an earlier plan,
or set `allow-unknown`.

### The merge gate: a role's inline policies are read wherever they come from

**Affects you if** the gate reads plans with IAM roles whose `inline_policy` is written in a
`dynamic` block, or that hold inline policies their configuration does not write.

The reader read a role's inline policies only where the plan's configuration showed the
`inline_policy` block, and the plan leaves a `dynamic` block out: a role given an administrator
policy that way was read as holding none, and a plan that opened a route through it could pass.
The inline policies a role holds without its configuration writing them - put on it by
`aws_iam_role_policy` or by hand, which the attribute reflects - went unread as well. Every
inline policy the plan holds a role to is now read; an empty block, `inline_policy {}`, holds
none.

What to do: nothing. A plan that passed can now block, on a route through such a role.

### The merge gate: every value the reader takes says whether the plan settles it

**Affects you if** the gate reads Terraform plans in which values are known only after apply.

The two sections above were found one value at a time. The reader now takes every value of a
plan through a read that says whether the plan settles it, and a test fails the build when a
reader takes a value any other way, or drops what a read says with no comment saying why that
is safe. Held to that, the reader showed more values it still took as absent when they were
known only after apply. Each is now listed in `incomplete`, and a run that finds no route
through the rest of the plan is `unknown` instead of `pass`:

- a security group rule's `type` or `self`;
- a tag that can mark a crown jewel - `crown-jewel`, `classification`, `data-classification`,
  `data`, `sensitivity` - or the whole `tags`, on an instance, a role, a Lambda function or an
  S3 bucket;
- an instance's `ipv6_address_count` or `ipv6_addresses`;
- a target group's `protocol` or `port`, and the `port` of a target registered in it;
- a load balancer's `subnet_mapping`, and the target groups a listener's weighted forward
  lists;
- an `aws_network_acl_rule` that lets traffic in, in any field, or whose `egress` is known only
  after apply;
- the API of an `aws_api_gateway_rest_api_policy`, the path of a REST resource whose parent or
  part is known only after apply, and an HTTP API integration's `connection_type`;
- a Lambda function URL's `authorization_type`, and a Lambda permission's `action`;
- the `namespace` or `service_account` of an EKS pod identity association, and the policy of an
  access policy association;
- a policy document - a trust policy, an inline or attached policy - written from references
  that lead to more than one value.

A value known only after apply that the configuration writes from no reference - a function
such as `uuid()` or `timestamp()`, or a constant the provider changes - was taken as one the
provider fills in, and is now the configuration's: unsettled. Where an unknown value can be
read as the most it could be, it is, and a plan that passed can now block: a load balancer's
`ip_address_type` reads as `dualstack`, a listener's `protocol` as every transport, and an
account-wide S3 Block Public Access whose `account_id` is known only after apply is no longer
taken for the plan's own account.

What the gate does not decide by stays out of `incomplete` when it is known only after apply:
names, route keys, statement ids, and tags that cannot mark a crown jewel, such as `Name`.

What to do: as for the first of these sections - nothing, if `unknown` failing the build is
what you want; otherwise create what the listed values refer to in an earlier plan, or set
`allow-unknown`.

### `ATTACKER_PROFILE_PRIORS`: what is not used is said

**Affects you if** you set `ATTACKER_PROFILE_PRIORS`.

An entry the engine could not use - `apt=0.3`, an unknown profile, a negative prior - was
dropped without a word, so a typo left the defaults in force. A prior of `NaN` or `Inf` was not
dropped at all: it made every prior, and every path's mixture score, `NaN`. Each entry not used
is now named in a warning at startup, `NaN` and `Inf` among them, and the priors in force are
logged.

What to do: look for `ATTACKER_PROFILE_PRIORS: entry ignored` in the log after the upgrade.

---

## 1.43.1

### The merge gate: a reference to one of several new instances is unknown, not clean

**Affects you if** the gate reads Terraform plans that create several instances of a resource
and refer to them by `count.index` or `each.key` - a rule that lets in
`aws_security_group.app[count.index].id`, a route table association of
`aws_subnet.public[count.index].id`, as a configuration that creates a subnet per zone usually
writes it.

Terraform writes such a reference as the whole resource, without the index, so the plan reader
can tell it names one of the instances but not which. It used to drop what it could not narrow
to one - the group a rule lets in, the subnet an association covers, the integration a route
calls, among about thirty such values - and a route through it went unseen: a plan that opened
the way to an administrator role could pass. Each such value is now listed in `incomplete`, and
a run that finds no route through the rest of the plan is `unknown` (exit 2) instead of `pass`.
A run that finds a route blocks as before.

The same goes for a list that restricts, when it is known only after apply: the subnets a
network ACL covers, the managed policies of a role, the roles or users an
`aws_iam_policy_attachment` attaches to. Unless the configuration names its members one at a
time - `[aws_subnet.a.id, aws_subnet.b.id]` - its references can stand for more members than
it will hold, and the reader applied the ACL or the policy to all of them. Where that can close
a route - an ACL that does not let the whole internet in on every port, a policy with a `Deny` -
the list is now listed in `incomplete` too.

What to do: nothing, if `unknown` failing the build is what you want. A plan that now comes
back `unknown` names the resources it could not settle: create the instances referred to in an
earlier plan, so that their identifiers are known, or set `allow-unknown` to let it through.

### The merge gate: a reference to the only new instance reads what the field holds

**Affects you if** the gate reads Terraform plans that create one instance of a resource with
`count` or `for_each` and refer to it by `count.index` or `each.key` - a function's `role` of
`aws_iam_role.app[count.index].arn`, an API Gateway integration's `uri` of a function's
`invoke_arn`.

Terraform writes such a reference without its attribute, and the reader took the resource's
`id`. That is not what some fields hold: a function's role is the role's ARN, an integration's
`uri` the function's invoke ARN, a route added through a VPC goes into its main route table. The
value then named nothing in the plan, and a route through it went unseen. The reader now takes
the attribute the field holds, and finds the route: a plan that passed can now block.

What to do: nothing. A plan that now blocks names the route it opens.

### The merge gate: a list read only in part is unknown, not clean

**Affects you if** the gate reads Terraform plans in which a list known only after apply - the
security groups of an instance, the groups or subnets of a load balancer or an ECS service, the
groups a rule lets in - is built in part from a reference the reader cannot follow to what it
will hold.

The reader follows each reference in such a list to the members it stands for. Where one could
not be followed, it kept the members it had found and read the list as complete: a member it
did not see, and a route through it, went unseen. Such a list is now listed in `incomplete`, and
a run that finds no route through the rest of the plan is `unknown` (exit 2) instead of `pass`.
The lists that restrict - the subnets a network ACL covers, a role's managed policies, the roles
or users a policy attachment attaches to - are listed when they can hold more than the reader
found, too: they can take in a subnet the ACL opens, a policy that grants, or a role the policy
is attached to. So is a list built from a sensitive variable or output: the reader never reads
one, so that its value goes neither into the graph nor into a note.

What to do: nothing, if `unknown` failing the build is what you want. A plan that now comes
back `unknown` names the resources whose lists it could not settle: create what they refer to
in an earlier plan, so that the list is known when the plan is made, or set `allow-unknown`.

### The merge gate: a list's members are read from variables and module constants

**Affects you if** the gate reads Terraform plans in which a list known only after apply also
takes members from a variable, or from a constant a module is called with or returns; or in
which an instance names its security groups by a `name` generated from `name_prefix`.

The reader did not read members from those: the list came out short, and a route through such a
member went unseen. It now reads the plan's variables, as Terraform records them, and what a
module is called with, defaults to or returns where it is a constant, and finds a group named by
`name` by the name it will have, written or generated. A plan that passed can now block.

What to do: nothing. A plan that now blocks names the route it opens.

## 1.43.0

### GraphQL: the graph view returns 10,000 nodes at most unless asked for a page

**Affects you if** a script or an integration reads `graph` without `limit` on an estate of
more than 10,000 nodes. The dashboard is not affected: it asks for the route it shows and
the nodes around it (`graph(around:)`).

`graph` with no `limit`, or a `limit` above 10,000, now returns the first 10,000 nodes by
id and the edges between them. It used to return the whole graph, and on a large estate
that one answer was the largest thing the API built - a request any viewer could send.
The new `total` field says how many nodes the scope holds, so a client can tell a whole
graph from a first page. Nodes now come back ordered by id at any size.

What to do: read `total`, and when it is larger than what came back, page with
`limit`/`offset` (`offset: 10000`, then `20000`, …).

### Helm: the production profile requests half a core

**Affects you if** you install with `values-production.yaml` on nodes with less than half
a core to spare. The backend's CPU request rose from `250m` to `500m`: the sizing it comes
from (the 10k-node row of [SCALE.md](SCALE.md#sizing-the-backend)) counted pathfinding
alone, and the risk simulation an analyzer pass also runs is nine tenths of the pass. A
10k-node pass is about ten seconds of CPU, which 250m stretched past the 30 s interval on
a busy node. To keep the old request, set `backend.resources.requests.cpu=250m`.

### The bus has a second consumer, for the reports a merge gate waits on

**Affects you if** you run more than one backend replica, manage the JetStream stream or
its consumers yourself, or watch consumer lag.

An ingest that names a commit (`?sha=`) - the scan a CI job's merge gate is waiting on -
is now published on its own lane, `<base>.gate.<source>`, and drained by a second durable
consumer, `normalizer-gate`. The `normalizer` consumer narrows from `<base>.>` to
`<base>.*`, which is every subject an earlier release published to. Both are set up on
start, on the stream that is already there; nothing to configure. Before, a gate's scan
waited behind whatever was queued ahead of it - a connector resyncing a large account is
thousands of messages - and the gate could give up and answer UNKNOWN.

- Add `normalizer-gate` wherever you watch `normalizer`'s pending and redelivered counts.
- During a rolling upgrade, a replica of the earlier release that restarts puts
  `normalizer` back on `<base>.>`, and a gate's report is then handled by both consumers.
  That writes it twice and changes nothing - a write is an upsert, and the batch
  bookkeeping records each message once - and the next upgraded replica to start narrows
  it again.
- **Rolling back:** the earlier release puts `normalizer` back on the whole stream and
  never reads the gate lane. Let `nats consumer info <NATS_STREAM> normalizer-gate` show
  nothing pending, then delete it with `nats consumer rm <NATS_STREAM> normalizer-gate`,
  or a gate report left on it is kept until `NATS_MAX_AGE` and never written. Under
  `GOVERNANCE_BACKEND=postgres`, a rollback also needs the database backup taken before
  the upgrade (next section).

### The merge gate's impact ledger is kept in the database

**Affects you if** `GOVERNANCE_BACKEND=postgres`.

What each commit found when it arrived - the ledger the commit status and the merge gate
read to tell the routes a change opened from those already there - is now saved by the
leader after each pass that changed it, in a new table, `impact_ledger`, and loaded by
every replica when it starts. A restart or a deploy used to lose it, and every commit
already in the graph was then judged by the per-commit rule, which counts every route
through it. The table is created on the first start, as the other stores' are; the first
start has nothing saved, so that start is the last one judged that way. With the file
backend the ledger stays in memory, as before.

The schema migration makes the database newer than earlier releases understand, so they
refuse to start against it: to roll back, restore the backup taken before the upgrade.

### Replicas share the analysis out by tenant

**Affects you if** you run more than one backend replica with `GOVERNANCE_BACKEND=postgres`,
alert on `perspectivegraph_analyzer_passes_total`, or sum the analyzer's per-tenant gauges
over the replicas.

Each tenant is now analysed by one replica at a time, the holder of its lease - a
PostgreSQL advisory lock per tenant, like the leader election's - and the replicas share the
tenants out between them. The holder publishes each pass in a new table, `analysis_passes`,
and the other replicas serve it from there within two seconds instead of computing it again.
The holder also takes over the tenant's side effects from the leader: commit statuses and
PR comments, drift alerts, the posture history, the pruning. It runs the tenant's KEV
holdout too, which every replica used to run, each reading every graph whole once a day. The
leader keeps the connectors and the audit retention. A replica that starts serves the passes already published at once,
where it used to serve nothing until its first pass. Nothing to configure: it is on whenever
the store is Apache AGE and the governance backend is PostgreSQL ([SCALE.md](SCALE.md#scaling-out-replicas)).

- **The stalled-analyzer alert.** A replica holding no tenant computes no pass, and on a steady
  graph the holder computes one an hour, so `rate(perspectivegraph_analyzer_passes_total[15m])
  == 0` fires on a healthy deployment. The shipped rule in
  `deploy/observability/prometheus-alerts.yaml` now reads
  `sum by (tenant) (rate(perspectivegraph_analyzer_checks_total[15m])) == 0`: the ticks at which
  the holder found the tenant current. Copy it if you keep your own rules.
- **Per-tenant gauges come from the holder only.** `perspectivegraph_analyzer_critical_paths`,
  `_graph_nodes`, `_graph_edges` and `perspectivegraph_graph_pending_edges` are exported by the
  replica holding the tenant, so a sum over the replicas counts each tenant once; it used to
  count it once per replica. `perspectivegraph_analyzer_tenants` is new: how many tenants a
  replica holds, 0 on one standing by.
- **During the rolling upgrade**, the replicas of the earlier release still analyse every
  tenant, and their leader still acts on every tenant, while an upgraded replica acts on the
  tenants it holds: until the last old replica is gone, a commit status or a drift alert can
  be posted twice, and the posture history can see a path close and reopen once. Nothing to
  clean up afterwards.
- **A PgBouncer in transaction mode** in front of the database never worked with the leader
  election and does not with the leases: the backend needs session mode.

The schema migration makes the database newer than earlier releases understand, so they
refuse to start against it: to roll back, restore the backup taken before the upgrade.

### The audit log is a chain per tenant, and a repeated read is one record

**Affects you if** the audit log is in PostgreSQL (`GOVERNANCE_BACKEND=postgres`) and you
read its tables or the `audit.prune` records yourself, or you count audit records - one per
request, or one per view of the attack map - on either backend.

Each tenant's records now form a hash chain of their own, in a new table, `audit_chain`, and
what belongs to no tenant - a denied credential, an alert, the retention - forms the
system's. An append locks its own chain, so one tenant's audit writes no longer wait for
every other tenant's. `audit_log` stays as it is: the replicas of the earlier release append
to it until the rolling upgrade is done, then nothing does, and it is verified and pruned
with the rest as the legacy chain.

- **Anchors.** Every hour the leader records in the system chain where every other chain
  ends (`audit.anchor`), so a chain cut short or deleted whole no longer verifies, and logs
  the anchor's sequence and hash (`audit: chain heads anchored`). Ship that log line off the
  machine: it is what a rewrite of the database itself cannot follow.
- **`verify-audit -postgres`** reports chain by chain; `-tenant NAME` verifies one tenant's
  chain, with the system chain that anchors it.
- **Retention** prunes every chain, the legacy one included, and records it once, in the
  system chain: `audit.prune`'s fields are `removed`, `cutoff`, `chains` (`tenant`,
  `removed`, `through_seq` for each chain it pruned) and `legacy`. The top-level
  `through_seq` is gone.
- **An unknown tenant.** An ingest naming a tenant no one configured is denied in the
  system chain, the name it claimed in the record's fields (`tenant`); it used to be the
  record's tenant, and in a chain per tenant every made-up name would have opened a chain.
- **Repeated reads**, on both backends. The first `api`, `view.attack_paths` or `view.graph`
  record of a kind - one principal, one action, the same fields - is written at once, as
  before; the same read made again within `AUDIT_READS_WINDOW` (a minute by default) is
  counted, and the window ends with one record carrying the read's fields plus `repeats`,
  `first` and `last`. A dashboard polling every five seconds wrote twelve `api` records a
  minute per user; it now writes one. A read whose result changed is another kind, recorded at
  once, and writes, exports, denials and ingests are still one record each. A crash loses
  the repeats not yet written, never a first read. `AUDIT_READS_WINDOW=0` records every
  read again.

As for `analysis_passes`, rolling back means restoring the backup taken before the upgrade.

### Apache AGE is written without Cypher's SET

**Affects you if** the backend's database role does not own the graph's tables, or you
read AGE's tables or the `last_seen` property yourself.

Writes go into AGE's label tables with set-based SQL now, every row found through an
index, and an element written again unchanged is not rewritten
([SCALE.md](SCALE.md#as-the-graph-grows) has the numbers: the cost per edge no longer grows
as the graph fills). Three things follow:

- **A label table or index the backend cannot create fails the write.** It used to log a
  warning and write by scanning the table; the event is now retried and then dead-lettered,
  as any failed write is. A role that created its graph, or was handed it with its tables as
  [OPERATIONS §3](OPERATIONS.md#what-the-engine-needs-of-it) says, can always create them.
- **`last_seen` moves less often.** An element observed again unchanged keeps its stored
  `last_seen` until that is a quarter of `GRAPH_TTL` old, an hour at most (an hour with no
  TTL). Pruning is unaffected - a TTL removes what has not been seen for the whole TTL -
  but a query of your own that reads `last_seen` sees it up to that much behind.
- **Each graph gets a one-row table, `_pg_version`**, created on the first write: the
  graph's version, which every replica reads to tell whether to analyse again. The API's
  new `status { fingerprint }` is that version.

### The graph in plain tables

**Affects you if** your PostgreSQL has no Apache AGE, or you mean to move the graph off it.

The graph can be kept in plain PostgreSQL tables instead of Apache AGE
([ADR 0001](adr/0001-graph-storage.md)). `GRAPH_STORE` (Helm: `graph.store`) picks the
store: `age`, `tables`, or `auto`, the default - AGE where the extension is installed, plain
tables where it is not.

- **An install with AGE carries on as it was.** A database that holds a graph in AGE has
  the extension, so `auto` keeps the graph there. Nothing to do.
- **A PostgreSQL without AGE holds the graph now** - RDS, Aurora, Cloud SQL, AlloyDB. The
  backend used to fall back to an in-memory graph there, or refuse to start in production;
  it keeps the graph in plain tables instead, a schema per tenant named
  `tables_<AGE_GRAPH_NAME>`, which its role needs `CREATE` on the database to make
  ([OPERATIONS §3](OPERATIONS.md#what-the-engine-needs-of-it)).
- **`ANALYZER_DB_PATHS` is AGE's alone.** With the graph in plain tables the backend
  refuses to start with it set.
- **A graph is never opened empty while the other store holds it.** The backend refuses to
  start a tenant on plain tables while AGE holds its graph and the tables do not, and the
  other way round. Under `auto` it refuses a graph both hold, too, and asks which is meant.

To move a graph from AGE to plain tables, with every replica of the backend stopped - one
still writing to AGE after the copy writes where the engine will no longer read:

```bash
perspectivegraph copy-graph -all -dry-run
perspectivegraph copy-graph -all
```

Then set `GRAPH_STORE=tables` and start the backend. `copy-graph` reads the database and
`AGE_GRAPH_NAME` from the environment, as the server does; with compose, run it as
`docker compose --profile app run --rm backend copy-graph -all`. On Kubernetes, scale the
backend to 0 and run it from wherever reaches the database with the backend's settings: a
pod from the backend's image, or the release's binary over `kubectl port-forward`.

Each graph is read whole under its write lock, copied into an empty schema in one
transaction, and compared with what was read before the transaction commits; AGE is not
written. A node AGE kept under two labels becomes one node with the newer label, and the
run says how many it merged. `-dry-run` does all of it and keeps nothing; `-tenant NAME`
copies one tenant's graph.

The AGE graph stays as it was: it is the way back. Set `GRAPH_STORE=age` and the backend
runs on it again, as it was at the copy; what was written since comes back as the
connectors run. To copy again after going back, drop the tables' schema first
(`DROP SCHEMA tables_<graph> CASCADE`): a copy goes into an empty schema only. Once you
need no way back, [remove the AGE graph](OPERATIONS.md#emptying-a-graph-and-removing-an-age-graph).
Not with `drop_graph` alone: triage, tickets and the audit log are often in the same schema,
and it deletes them too.

### Docker Compose: the credentials are in docker-compose.vm.yml, and prod.yml is gone

**Affects you if** you run the single-VM recipe, or a compose stack of your own with
`docker-compose.secrets.yml` or `docker-compose.prod.yml`.

Seven compose files are five. `docker-compose.secrets.yml`, which mounted the credentials as
files, is part of [`docker-compose.vm.yml`](../docker-compose.vm.yml) now: the single-VM
stack resolves to exactly the configuration it did. `docker-compose.prod.yml`, which mounted
one directory, is gone.

- **Single VM.** Upgrade through `make prod-init`, as always: it takes
  `docker-compose.secrets.yml` out of the `COMPOSE_FILE` line of your `.env`. Run
  `docker compose` before it and Compose stops on the missing file.
- **A stack of your own.** Drop the two files from your `-f` flags or `COMPOSE_FILE`. What
  they mounted goes in a `docker-compose.override.yml` beside `docker-compose.yml`. Compose
  reads it on its own only when no `-f` flag and no `COMPOSE_FILE` name the files; otherwise
  name it with them.
  [OPERATIONS](OPERATIONS.md#keeping-secrets-out-of-the-environment) has the credentials,
  and the hand-assembled recipe in [§2](OPERATIONS.md#2-secure-configuration-reference) the
  TLS certificate.

### Docker Compose: the bus runs inside the backend, and the NATS container is gone

**Affects you if** you run the stack with Docker Compose: the demo, `make up-full`, the
single-VM recipe, or your own `.env` on `docker-compose.yml`. The Helm chart keeps its NATS
and is not affected.

The backend runs the event bus inside its own process, with its stream on the backend's
volume (`NATS_EMBEDDED_DIR`, in the
[configuration reference](manual/configuration.md#event-bus-nats-jetstream)). The `nats` and
`nats-ready` services are gone from `docker-compose.yml`, and ports 4222 and 8222 with them.
The single-VM recipe loses its NATS password, and `deploy/nats/nats.conf` is removed.

- **Single VM.** `make prod-init`, the upgrade, removes the old `perspective-nats`
  container. `secrets/nats_password` and `secrets/nats_auth.conf` are no longer read:
  delete them. The old stream's volume stays until you remove it -
  `docker volume ls` names it, `<project>_perspective-natsdata`.
- **Your own `.env`.** Unset or empty, `NATS_URL` now means the bus inside the backend. A
  `NATS_URL` naming the compose NATS (`nats://nats:4222`) stops the backend: `NATS_URL` and
  `NATS_EMBEDDED_DIR` both set refuse to start. Remove it. `NATS_USER` and `NATS_PASSWORD`
  set for the old container are ignored, with a warning; remove them too. To keep a NATS
  server of your own, set `NATS_URL` to it and `NATS_EMBEDDED_DIR=` (empty): an empty value
  turns the bus inside the backend off.
- **Events in flight.** The old container's stream does not move into the backend: what
  was accepted and not yet applied when you upgrade is dropped, with the dead letters and
  the merge gate's batch records. Upgrade when no report is on its way. A connector's next
  run sends its estate again; a merge-gate check that was waiting on its report fails
  closed, and is run again.
- **Anything else on the compose stack.** `make down` removes the old container
  (`--remove-orphans`); with `docker compose` alone, `docker compose up -d
  --remove-orphans`.
- **Contributors.** `make up` starts Postgres alone, and `make run-backend` keeps the bus's
  stream in `.data/nats`. A `.env` with `NATS_URL=nats://localhost:4222` makes it refuse
  to start: empty it. The broker's integration tests need a NATS server of their own
  ([CONTRIBUTING](../CONTRIBUTING.md#dev-loop)).

---

## 1.39.4

### Helm: a default install runs the production profile, and names its credentials

**Affects you if** you install or upgrade the chart with `backend.env` or
`networkPolicy.enabled` left at their defaults. The single-VM recipe and `make demo` do not
use the chart.

`backend.env` now defaults to `production`, and `networkPolicy.enabled` to `true`. A release
on the old defaults ran the demo profile: the API and ingest were open to every pod in the
cluster, and to anyone the Service or an ingress let in. In the production profile the
backend refuses to start without an API credential and an ingest secret, so the chart now
refuses to render until it knows where they come from, with an error that names the choices:

- `secrets.generate=true`: the chart generates an admin token, the ingest secret and the
  encryption keys, and keeps them across upgrades. `helm install` and `helm upgrade` only;
- `secrets.existingSecret`: a Secret you manage, the way that works under Argo CD;
- `auth.apiTokens` (or `auth.oidc.*`) together with `ingest.hmacSecret`, as values;
- `backend.env=demo`, to keep running unauthenticated in a cluster you trust.

What to do before the next `helm upgrade`:

- **To keep a release as it ran**, open, add `--set backend.env=demo`.
- **To move it to the production profile**, pick one of the other three. From the next
  start, every API caller needs the token and every scanner that posts to `/ingest` has to
  sign with the secret. With `secrets.generate=true` the install notes print how to read
  both back.
- **NetworkPolicy** comes on either way: the bundled Postgres and NATS then accept the
  backend alone. List anything else that connects to Postgres, a backup job say, in
  `networkPolicy.postgresFrom`; the bus has no such list, so something else on it needs
  `networkPolicy.enabled=false`. No policy selects the backend or the dashboard unless
  `networkPolicy.backendFrom` is set, so the ingress controller reaches them as before.
  Under CloudNativePG the operator must run in `postgres.cloudnativepg.operatorNamespace`
  (`cnpg-system` by default), or it loses its instances.

To see which profile a release runs:

```bash
kubectl get configmap -l app.kubernetes.io/name=perspectivegraph -o jsonpath='{.items[*].data.PG_ENV}'
```

### Encrypted stores refuse a record the key did not seal

**Affects you if** `STORE_ENCRYPTION_KEY` is set and the stores already held data when it
was: the file-backed governance stores (`SUPPRESSIONS_PATH`, `TICKETS_PATH`,
`VALIDATIONS_PATH`, `HISTORY_PATH`) and the audit log - on `AUDIT_LOG_PATH`, or in the
database under `GOVERNANCE_BACKEND=postgres`. Stores that had a key from their first
write, as the single-VM recipe's do, are sealed already. A Helm release that moves to
`secrets.generate=true` (above) with `persistence.enabled` gets a key for the first time,
and is affected.

With a key, the engine used to read a record it had not sealed, so that stores written
before the key stayed readable. The same rule let anyone who could write to the volume,
without the key, add a suppression that hides a path, or rewrite the audit chain, whose
hashes carry no key. Such a record is now refused. On a file store or the audit log's
file, the engine stops at startup with `data is not sealed with STORE_ENCRYPTION_KEY` and
the way out in the log. In the database, where the engine appends without reading back,
`verify-audit -postgres` fails on it.

What to do: seal what predates the key, once, with the engine stopped. See what it finds
first:

```bash
perspectivegraph seal-stores -dry-run
perspectivegraph seal-stores
```

It reads the stores, the key and the governance backend from the environment, as the
server does; with compose, run it as `docker compose --profile app run --rm backend
seal-stores`. It reports each store it seals, and it refuses to seal an audit chain that
does not verify. On Kubernetes, set `crypto.sealExisting=true` for one `helm upgrade`,
check that the backend's log names each store as sealed, and set it back to `false`: left
on, every start seals whatever plaintext it finds.

A record that turns up in plaintext after the stores were sealed was not written by the
engine. Compare the store with a backup before you seal anything.

### A tenant has one spelling, from authentication on

**Affects you if** a tenant name in `API_TOKENS`, the OIDC tenant claim, `X-Tenant` with
`INGEST_HMAC_SECRETS`, or `CONNECTOR_TENANT` has capitals, spaces, or characters outside
`[a-z0-9_]`. A deployment whose tenants are all written that way already sees no change.

The engine normalizes a tenant's name (`Acme-Corp` is `acme_corp`), and the graph, the
analyzer and the history always keyed it so. The suppressions, tickets and verdicts kept
the name as the token spelt it instead. For the verdicts, two halves of the engine never
met for such a tenant: the analyzer's calibration trend, read under the normalized name,
left out every verdict posted through the API, and the dashboard, read under the token's
spelling, left out the verdicts the KEV holdout records. Authentication now normalizes the
tenant once, and every store keys it that way:

- The records written under the old spelling move to the normalized one at startup. In
  the database, the backend's log says `rows re-keyed to the normalized tenant`. In the
  file stores they are read normalized, and written out at the next change.
- Where two spellings of one tenant suppressed the same path, the later decision stands.
- `/auth/me` and the audit records written from now on carry the normalized name. The
  records already in the audit log keep the name they were written with, because the
  chain covers it.

What to do: nothing, for the upgrade itself. Before **rolling back** to an earlier release,
restore the governance stores from a backup taken before this one: earlier releases look
the moved records up under the old spelling, and would not find them.

### Single VM: Caddy is built with Go 1.27.4 and OpenTelemetry 1.47.0

**Affects you if** you run the single-VM recipe (`make prod-init`). Nothing else contains
Caddy: neither the Helm chart nor the other compose files use it. The engine's images are
built with Go 1.27.4 as well, and need only the usual upgrade.

The recipe compiled Caddy with Go 1.27.3, whose `net/http` carries GO-2026-6859
(CVE-2026-97054): once a `MaxBytesReader` limit is exceeded, Go sets `Connection: close` on
the response without synchronisation, and an HTTP/1 server whose handler reads the request
body while a response header is being written can panic on the race. `govulncheck` traces
calls from Caddy into the package, as it does from the engine, and Go 1.27.4 fixes it.

The same build moves OpenTelemetry's `sdk`, `sdk/log` and `trace` to 1.47.0, out of
GHSA-q7gw-24fr-5p69 (CVE-2026-128085): `AttributeValueLengthLimit` did not shorten a value
made of U+FFFD runes. In Caddy only the `tracing` directive sets up the SDK that applies the
limit, and the recipe's Caddyfile does not use it, so this one is not reached; the bump keeps
the image clear of it all the same.

What to do: upgrade as [the recipe describes](manual/single-vm.md#upgrade). `make prod-init`
rebuilds Caddy's image; `docker compose up -d` on its own keeps the old one running. To see
what the running Caddy was built with:

```bash
docker compose exec caddy caddy build-info | grep -E '^go[[:space:]]|otel/sdk[[:space:]]'
```

The two lines name `go1.27.4` and `v1.47.0` once the upgrade is done.

## 1.39.3

### Single VM: Caddy is built with klauspost/compress 1.20.4

**Affects you if** you run the single-VM recipe (`make prod-init`). Nothing else contains
Caddy: neither the Helm chart nor the other compose files use it.

The recipe compiled Caddy 2.11.9 with `github.com/klauspost/compress` v1.20.1, the version
that release requires. GO-2026-6865 (CVE-2026-116591), a panic on two-block frames in its
FSE and Huffman coders, is filed against it, and unlike the HTTP/2 advisories of 1.37.0 this
one is reached: the recipe's Caddyfile compresses responses with `encode zstd gzip`, and
`govulncheck` traces calls from Caddy into the advised functions. No Caddy release moves the
dependency yet, so [`deploy/caddy/go.mod`](../deploy/caddy/go.mod) now names v1.20.4, and CI
runs `govulncheck` on that module as it does on the engine.

What to do: upgrade as [the recipe describes](manual/single-vm.md#upgrade). `make prod-init`
rebuilds Caddy's image; `docker compose up -d` on its own keeps the old one running. To see
what the running Caddy was built from:

```bash
docker compose exec caddy caddy build-info | grep klauspost/compress
```

The line names `v1.20.4` once the upgrade is done.

## 1.39.2

### Ingest refuses v1 signatures by default, and the gate no longer sends one

**Affects you if** something posts to the ingest endpoints with a signature of its own
making that is v1 only (`X-PerspectiveGraph-Signature: sha256=…`, the body alone). The
`gate` subcommand from 1.20, the GitHub Action, `perspectivegraph ingest` and the Postman
collection all sign v2 and keep working.

The v1 signature covers the body alone. While the engine accepted it - the default until
now - a captured request could be sent again at any time, or with `?sha=` changed to put its
findings, or its lack of them, on another commit. And because the gate signed both, every
report it posted carried a v1 as well: strip the v2 header from a captured one, and what was
left was a request the default accepted. `INGEST_HMAC_ACCEPT_V1` now defaults to `false`,
and the gate sends v2 alone.

What you will see: a sender that signs only v1 gets `401`, with a message naming
`X-PerspectiveGraph-Signature-V2`, and
`perspectivegraph_auth_denied_total{surface="ingest",reason="v1_refused"}` counts it. To find
such a sender before you upgrade, check that this stays at zero on the running version:

```
sum(increase(perspectivegraph_ingest_signatures_total{version="v1"}[7d]))
```

What to do: move the sender to v2 - [how to sign](manual/onboarding.md#authentication).
Until you can, set `INGEST_HMAC_ACCEPT_V1=true` (Helm: `ingest.hmacAcceptV1: true`), and know
that for as long as it is on, that sender's requests can be replayed. A `gate` binary older
than 1.20 signs v1 only. The GitHub Action runs the newest release unless its `version` input
pins one, and the GitLab template the one `PERSPECTIVEGRAPH_VERSION` names: a pin older than
1.20 has to move.

### With several tenants, an OIDC token has to name its own

**Affects you if** you sign users in with OIDC and configure a tenant besides the default -
in `INGEST_HMAC_SECRETS`, `API_TOKENS` or `CONNECTOR_TENANT`.

A token without the tenant claim (`OIDC_TENANT_CLAIM`, `tenant` unless renamed) used to be
read as the default tenant's. With one tenant that is right; with several, the default is a
tenant like the others, and a subject the IdP failed to place in one read its graph. Such a
token is now refused with `401`, and the engine logs once which claim it is missing. A
single-tenant deployment is unaffected.

What to do: have the IdP mint the claim for every user, including `default` for the default
tenant's users, before you upgrade.

### Two names for one tenant, or two ingest secrets for one, stop the engine

**Affects you if** your configuration spells a tenant two ways that differ in more than
case - `acme-corp` and `acme.corp`, across `INGEST_HMAC_SECRETS`, `API_TOKENS` and
`CONNECTOR_TENANT` - or gives one tenant two ingest secrets (`Acme:s1,acme:s2`, or
`INGEST_HMAC_SECRET` together with `default:` in `INGEST_HMAC_SECRETS`).

Tenant names are normalized to `[a-z0-9_]`, so those names were already one graph: two
customers named that way read each other's attack paths, and the second ingest secret
silently replaced the first, so a sender signing with it was refused. The engine now
refuses to start and names both entries.

What to do: spell each tenant one way, best already in `[a-z0-9_]`, and give each one
ingest secret.

### Production refuses a passphrase as STORE_ENCRYPTION_KEY

**Affects you if** `PG_ENV=production` and `STORE_ENCRYPTION_KEY` is anything but 64 hex
characters. The Helm chart's generated key and `make prod-init` are 64 hex characters, so
only a key someone typed is affected.

A passphrase becomes the key through a single SHA-256, so whoever holds an encrypted backup
can test guesses at hashing speed. The engine now refuses to start with one in production,
and warns about one elsewhere.

What to do: to keep the stores already encrypted readable, set the passphrase's SHA-256 as
the key - it is the same key, written out:

```bash
printf %s "$PASSPHRASE" | sha256sum | cut -d' ' -f1
```

On macOS use `shasum -a 256` in place of `sha256sum`. That makes the strength of the key the strength of the
passphrase, no more: for a new deployment, generate one with `openssl rand -hex 32`.

## 1.37.0

### Single VM: Caddy is built with golang.org/x/net 0.60.0, and a scan of it is clean

**Affects you if** you run the single-VM recipe (`make prod-init`) from 1.36.0 - above all
if you scan what you run. Nothing else contains Caddy: neither the Helm chart nor the other
compose files use it.

The recipe compiles Caddy on your machine, and 1.36.0 compiled release 2.11.7 with the
dependencies that release names - among them `golang.org/x/net` v0.59.0. Five HTTP/2
advisories are filed against that version (GO-2026-6603, -6610, -6611, -6612 and -6617;
three of them let a client crash or exhaust a server), and a scanner reports them on that
build: Trivy by the module's version, `govulncheck` by the names of the functions Caddy
calls.

What runs is narrower than what they report. Compiled with Go 1.27, `golang.org/x/net/http2`
serves and dials through the standard library's HTTP/2, and its own server and client are
left out of the build by their build tags. The recipe compiles with Go 1.27.2, which has all
five fixed. Checked on the binary 1.36.0 builds: it holds no symbol of `x/net`'s HTTP/2
server, and the standard library's in its place. What it does hold of the code the fixes
touch - `x/net`'s frame reader and its wrapper around the standard client - is not what
answers HTTP/2 on port 443.

So no way to exploit these against the recipe as shipped is known - and it is fixed anyway,
because the answer to a scanner's finding should not be an argument about build tags. No
Caddy release moves that dependency yet, so the recipe now builds Caddy from a module of its
own, [`deploy/caddy/go.mod`](../deploy/caddy/go.mod): what Caddy 2.11.7 requires, except
`golang.org/x/net` v0.60.0. Trivy scans the image built from it on every change.

What to do: upgrade as [the recipe describes](manual/single-vm.md#upgrade) - check out the
release and run `make prod-init`, which rebuilds Caddy's image and replaces its container.
The certificates, the credentials and `.env` are kept. `docker compose up -d` on its own is
not enough: Caddy's image is built on your machine, not pulled, so without the build the old
one keeps running. To see what the running Caddy was built from:

```bash
docker compose exec caddy caddy build-info | grep golang.org/x/net
```

The line names `v0.60.0` once the upgrade is done.

## 1.36.0

### Helm: the backend runs as its own service account, and no pod mounts an API token

**Affects you if** you deploy with the Helm chart and bound a cloud role to the namespace's
`default` service account - an IRSA annotation on it, or an EKS Pod Identity association
naming it - so that the AWS connector could read the account.

The backend now runs as `<release>-perspectivegraph-backend`, a service account the chart
creates (`serviceAccount.create`, on by default), so a role bound to it reaches the backend
and nothing else in the namespace. A role bound to `default` no longer reaches the backend:
the connector reads with the node's role, or not at all, and `GET /connectors` reports the
error. No pod in the chart mounts a Kubernetes API token any longer either - none of them
calls the API - so every pod is replaced on upgrade.

What to do, if you bound a role to `default`: move it. Either recreate the EKS Pod Identity
association with `--service-account <release>-perspectivegraph-backend`, or put the IRSA
annotation in `serviceAccount.annotations` (and the service account's name in the role's
trust policy). To keep the old binding instead, set `serviceAccount.create=false` and
`serviceAccount.name=default`.

### Restoring a pg_dump: the documented recipe left the graph detached

**Affects you if** you restored the database from a `pg_dump` following the backup section
of [OPERATIONS](OPERATIONS.md#4-backup--restore-the-graph-is-sensitive-data) - and you will
have noticed: every query since answers `graph with oid N does not exist`, and the dashboard
is empty. Dumps themselves were always complete; physical backups (CloudNativePG's) are not
affected.

Apache AGE names each graph in its own catalog by the OID of the graph's schema, `pg_dump`
writes that as a plain number, and the schema a restore creates gets a new one. The recipe
stopped at `pg_restore`, so the catalog kept pointing at the old schema. It now ends with a
step that points it at the restored one - found by restoring a dump in CI, which the
single-VM recipe's check now does on every change.

What to do, on a database restored that way: run, as a superuser,

```sql
BEGIN;
SET LOCAL session_replication_role = replica;
UPDATE ag_catalog.ag_label l SET graph = g.namespace::oid
  FROM ag_catalog.ag_graph g
 WHERE l.graph = g.graphid AND g.graphid <> g.namespace::oid;
UPDATE ag_catalog.ag_graph SET graphid = namespace::oid WHERE graphid <> namespace::oid;
COMMIT;
```

then restart the backend. On a database that was never restored, it changes nothing.

## 1.35.0

### Terraform plans: load balancers, ECS, API Gateway, EKS and network ACLs are read

**Affects you if** you gate Terraform plans (`source: terraform`).

A plan's load balancers, ECS services, API Gateway APIs, EKS access and network ACLs were
skipped: a pull request that put an instance behind a public load balancer, published an API
route that asks for no credentials, or gave a pod an administrator role passed as `clean`. They
are read now, and such a plan blocks. A network ACL that keeps the internet out of a subnet now
keeps a plan's instance there from being reported, too.

As with security groups in 1.34.1, what a plan changes of one of these that it does not define -
a listener on a load balancer another configuration manages, a route on such an API, a rule on
such a network ACL - is listed in `incomplete` unless `aws-region` reads the account, and a run
that finds no route then answers `unknown` (exit 2) where it answered `clean`.

What to do: nothing, if the job sets `aws-region`. Otherwise expect `unknown` on plans that
change load balancers, APIs or network ACLs they do not define: add `aws-region` - a job that
runs `terraform plan` already holds AWS credentials - or set `allow-unknown`.

---

## 1.34.1

### A Terraform plan that opens what it does not describe is no longer clean

**Affects you if** you gate Terraform plans (`source: terraform`).

A security group serves whatever uses it, and a plan holds only what its configuration manages.
A plan that added a rule to a group another configuration manages, or launched an instance into
such a group, was judged without the rest of that group: the instances elsewhere that the new
rule opens, the rules elsewhere that the new instance meets. Measured on a real account, a plan
putting an instance with an administrator role into a group open to SSH passed as `clean`, with
the account read live or not.

With `aws-region` (`-aws-region`) the plan's network is now laid over the account's, as the live
read describes it, and those routes are found. Without it - the plan alone, an `estate` file, or
server mode - what the plan opens of a security group, subnet or route table it did not create,
and the rules of a group it uses but does not hold, are listed in `incomplete`: a run that finds
no route then answers `unknown` (exit 2) where it answered `clean`.

What to do: give the job `aws-region` and a read-only role - a job that runs `terraform plan`
already holds AWS credentials. To keep passing such plans without it, set `allow-unknown`,
knowing that the gate then does not see those routes.

---

## 1.32.0

### Helm values are checked against a schema

**Affects you if** you install with Helm and pass your own values file or `--set` flags.

The chart now ships a `values.schema.json`, and Helm checks your values against it on
`install`, `upgrade`, `lint` and `template`. A key the chart does not know - a misspelt
`netwrokPolicy:`, or one an earlier release removed - used to be ignored, leaving the setting
you meant at its default; now the command fails and names the key. A value of the wrong type
fails the same way.

What to do: before upgrading, run `helm lint` or `helm template` with your values and fix or
remove any key it reports.

### The account's Block Public Access is read, and a closed bucket is retracted

**Affects you if** you send Cloud Custodian exports that include S3 buckets.

A bucket whose policy is public was reported open even when the account's Block Public Access
kept every stranger out: the collector read only the bucket's own settings. It now also reads the
account's, from an `aws.account` resource that Custodian's `s3-public-block` filter annotates, and
applies the stricter of the two, setting by setting, as S3 does. A bucket's exposure is now written
either way, too: a bucket closed after one export - by its owner, or by such a setting - is
retracted by the next, where before it stayed open in the graph.

What to do: add the `aws.account` policy shown in the [onboarding
guide](manual/onboarding.md#cloud-custodian-cloud-inventory--iam) to your Custodian export. It
needs `s3:GetAccountPublicAccessBlock`, which `SecurityAudit` includes. Without it, buckets are
judged as before. Expect fewer routes starting at public buckets on accounts that block public
access.

---

## 1.31.0

### API Gateway is read: an open route is a way in

**Affects you if** you publish Lambda functions, or private load balancers, through Amazon
API Gateway.

A function with no URL of its own, published through an API, was not an entry point: the
Lambda collector marked it `invoked_by` API Gateway and stopped there, since whether the API
asked for credentials was not read. A new collector, `POST /ingest/apigateway`, and a new AWS
connector feed, `apigateway`, read REST, HTTP and WebSocket APIs. An API that is deployed, not
private, and has a route asking for nothing - no authorizer, no API key - is an entry point,
unless a REST API's resource policy keeps strangers out; each open route leads to its Lambda
function, or through a VPC link to its load balancer. Routes behind an authorizer lead
nowhere. APIs are a new node label, `API`.

The resource-policy reader also learned the commonest API policy: allow everyone, then deny
everyone outside a list of addresses or a VPC endpoint. That keeps an internet attacker out,
and is now read so.

What to do: nothing - `apigateway:GET` is inside `SecurityAudit`. A custom read-only role
needs `apigateway:GET`; without it the connector reports the error for that feed and reads the
rest. Expect new routes through public APIs.

---

## 1.30.0

### Load balancers are read, and the routes behind them appear

**Affects you if** you use the AWS connector or send cloudnet bundles, and your workloads sit
behind a load balancer - which is most AWS estates.

The network feed read security groups, instances and subnets but no load balancer. An instance
or ECS service in a private subnet behind an internet-facing load balancer was rightly called
unexposed, and since nothing in the graph led to it, no route through it was found. The network
pull now reads application and network load balancers with their listeners and target groups:
an internet-facing one is an entry point on the ports its listeners serve that its security
groups admit, and it routes to its targets - instances, ECS services through the target groups
they register in, Lambda functions, other load balancers.

The Cloud Custodian collector also read load balancers only under `aws.elb` and `aws.elbv2`.
Custodian calls application and network load balancers `aws.app-elb`, so a real export's were
dropped; they are read now, and keyed like the network feed's, so the two meet.

What to do: nothing - the reads are inside `SecurityAudit`. A custom read-only role needs
`elasticloadbalancing:DescribeLoadBalancers`, `DescribeListeners`, `DescribeTargetGroups` and
`DescribeTargetHealth`; without them the connector logs a warning and reads the rest of the
network. Expect new routes, many of them through load balancers you know well.

---

## 1.29.1

### Public means what AWS means by it, for bucket and function policies

**Affects you if** you send S3 buckets through Custodian, or read Lambda functions.

1.29.0 read a statement open to every principal as narrowed by any condition except TLS. AWS
does the opposite: a statement is public unless a condition confines it to fixed values of a
short list of keys - the caller's account, organization or ARN, its source network
(`aws:SourceIp` no wider than `/8`), the resource or account calling. Checked against AWS's
own verdict (`GetBucketPolicyStatus`) on a real account, three bucket policies 1.29.0 called
private are public: a condition on `aws:Referer`, `aws:SourceVpc` set to `vpc-*`, and
`aws:SourceIp` set to `0.0.0.0/1`. A conditional `Deny` - the common "deny unless over TLS" - no
longer cancels a public `Allow`.

A function URL without authentication created since October 2025 also needs
`lambda:InvokeFunction` granted to everyone; without it Lambda answers 403, and 1.29.0 called
such a function open. The connector now reads the URL's `CreationTime` to tell; a URL older than
November 2025, or one whose bundle lacks `CreationTime`, is judged by the older rule.

What to do: nothing. Expect more public buckets, among them any whose only restriction is a
`Referer`, and fewer open functions. `make entrypoints-lab-aws` reruns the comparison on your
own account.

---

## 1.29.0

### Routes cross between an EKS cluster and its AWS account

**Affects you if** you run EKS and send cluster dumps alongside AWS data.

The cluster and the account were two graphs side by side: no route crossed from a pod into
an IAM role, or from an IAM role into the cluster. Now:

- a service account annotated for IRSA assumes its IAM role;
- a pod that can escape its container reaches its node's EC2 instance, and so the
  instance's role - for this, add `node` to the dump and send it with `?account=<id>`;
- an IAM role or user mapped in `kube-system/aws-auth` assumes the cluster roles its groups
  are bound to in that cluster, and `system:masters` is cluster-admin - add the ConfigMap to
  the dump;
- EKS Pod Identity associations and access entries, which only the EKS API holds, come from
  the AWS connector (or `POST /ingest/eks`). Access entries are inside `SecurityAudit`; Pod
  Identity needs `eks:ListPodIdentityAssociations` and `eks:DescribePodIdentityAssociation`,
  and without them the connector logs a warning and reads the rest.

What to do: send each cluster's dump with `?cluster=<its EKS name>` so the EKS data meets it.
Expect new routes, many of them P1: an IAM role with cluster-admin through aws-auth or an
access entry, reachable from wherever that role is reachable, is exactly the route that was
missing.

### Exposure is decided port by port, and closing a security group retracts it

**Affects you if** you ingest cloud network data (the AWS connector, a cloudnet bundle, the
Azure network feed).

What the internet reaches of an instance is now the ports that pass every layer: its
security groups (protocol and ports read, IPv6 sources read from `Ipv6Ranges` - before, an
IPv6-open group was never seen), a public address (when the record carries addressing, as
`describe-instances` does), a route to an internet gateway for that address family, and the
NACL port by port, first match by rule number (before, the first internet entry decided for
every port, so "allow 443, deny all" opened SSH too). ICMP alone is no longer an entry point.
Azure NSGs are evaluated by priority with `Deny` rules applied; only `Allow` rules were read.
The ports appear on the node (`exposedPorts`, `exposedManagementPorts` in GraphQL) and on
`CONNECTS_TO` edges.

Exposure is also retractable now. The network source wrote `internet_exposed` only when it
was true, and properties accumulate, so an instance stayed exposed after its group was
closed - and Custodian, which sees only a public address, could re-expose one the network
source had cleared. The network source now writes its verdict either way
(`network_exposed`), and where present it decides.

What to do: nothing. Expect fewer exposed instances on the next network ingest, and some new
ones open only on IPv6. An instance flagged before the upgrade keeps its flag until the
network source describes it again.

### A role open to every GitHub repository is an entry point

**Affects you if** your IAM roles trust GitHub Actions' OIDC issuer.

The IAM reader read the `AWS` and `Service` principals of a trust policy and ignored
`Federated` ones. A role that trusts `token.actions.githubusercontent.com` without pinning
the token's `sub` to an owner can be assumed by a workflow in any repository on GitHub - and
the engine did not see it. It now draws a *GitHub Actions* identity provider into the role;
when the trust is open, that node is an entry point and the routes from it appear, often as
P1.

What to do: nothing to upgrade. To close such a route, add a `StringEquals` (or
`StringLike`) condition on `token.actions.githubusercontent.com:sub` naming your
repositories, e.g. `repo:acme/payments:ref:refs/heads/main`.

### Bucket policies, Lambda functions and ECS services are read

**Affects you if** you send S3 buckets through Custodian, or run Lambda or ECS.

- **S3.** A bucket was public only through an ACL grant; its policy was not read, and since
  April 2023 a policy is how a bucket is made public. Now a statement allowing `s3:GetObject`
  (or `s3:PutObject`) to every principal, with no condition narrowing who, makes the bucket
  public, and the node says how (`public_via`). Block Public Access, when the export carries
  it (`c7n:PublicAccessBlock`), closes what it closes. The roles and users a bucket policy
  names get a `HAS_PERMISSION` edge to the bucket.
- **Lambda.** New source, `POST /ingest/lambda`, and a new AWS connector feed, `lambda`: a
  function anyone can invoke - a function URL without authentication, or a policy open to
  every principal - is an entry point, and it assumes its execution role. Functions are a new
  node label, `Function`.
- **ECS.** The network feed (`ecs_services` in a cloudnet bundle, read by the connector)
  draws each awsvpc service as a workload exposed by the same rules as an instance, assuming
  its task role.

What to do: keep `Policy` in the Custodian `aws.s3` output (it is there by default). The
connector's reads are all inside `SecurityAudit`. A custom read-only role needs
`lambda:ListFunctions`, `lambda:GetFunctionUrlConfig`, `lambda:GetPolicy`, `lambda:ListTags`,
`ecs:ListClusters`, `ecs:ListServices`, `ecs:DescribeServices` and
`ecs:DescribeTaskDefinition`; without them the connector reports the error for that feed and
reads the rest. Expect new routes from public buckets and functions.

---

## 1.28.3

### The IAM reader reads NotAction, and no longer lets a conditional Deny hide an escalation

**Affects you if** your IAM policies use `NotAction`, `NotResource`, or a `Deny` with a
`Condition`.

The reader said it erred toward reporting too much; three shapes made it report too little. An
`Allow` written with `NotAction` ("everything except…") was not read at all, so every escalation
it grants was missed. A `Deny` with a `Condition` - "unless MFA", "unless from this network" - was
applied as if it always held, hiding an escalation that is real whenever the condition is not
met. A `Deny` with `NotResource` was applied to the whole account.

Now a `NotAction` `Allow` grants everything but what it names, a `NotResource` `Deny` is not
applied (like any `Deny` confined to specific resources), and a conditional `Deny` is not applied
either: an escalation that only it might block is reported at `0.5` and marked
`deny_condition_unevaluated`, the way an unreadable permissions boundary is. `redteam -compare`
grades such a claim `unsettled (conditional)` when AWS refuses it, since AWS answered for one
request context.

What to do: nothing. New escalation edges appear at the next IAM pull or upload; none that was
reported before goes away.

### Load balancers and databases from Custodian are keyed by Region too

**Affects you if** your Custodian bundles carry resource ARNs (real exports do) or a `region`.

A load balancer's name and an RDS identifier are unique per account *and* Region; 1.28.2 added
the account only, so `prod-db` in two Regions of one account was still one database. The Region
now comes from the resource's ARN (`LoadBalancerArn`, `DBInstanceArn`), else from an optional
`region` field on the bundle. And a load balancer is linked by its `app` tag only to instances
in its own Region - read from their `Placement.AvailabilityZone` - since it cannot route anywhere
else; an internet-facing ALB in one Region used to lead into instances of another.

What to do: a data classification of a database names its `region` as well as its `account`.
Load balancer and database nodes from exports that carry a Region get new ids; the old ones stay
until `GRAPH_TTL` prunes them, or start from an empty graph. An export without ARNs or `region`
keeps the ids it had.

---

## 1.28.2

### An SBOM component and the library Trivy reports are one node

**Affects you if** you send SBOMs to `/ingest/supplychain` and Trivy reports for the same
images.

The SBOM keyed a component `name:version`, while Trivy keys name and version apart, and it
named a Maven package by its artifact where Trivy says `groupId:artifactId`. Every component
both feeds report was two nodes, and the SBOM's never carried the CVE Trivy found on it. No
route was invented or lost - Trivy's node carried the CVE - but inventories and counts saw
those components twice. The SBOM now keys a component as Trivy does, reading Trivy's name for
it from its `purl`, and both write `DEPENDS_ON` at the same probability, so the converged edge
does not depend on which arrived last.

What to do: SBOM component nodes get new ids. An SBOM upload is a partial observation unless
sent with `?snapshot=<scope>`, so the old nodes stay until `GRAPH_TTL` prunes them; re-send
with `?snapshot=` or start from an empty graph. A plain component list without `purl` keeps
each `name` as given: write Maven components as `groupId:artifactId` there, or add the `purl`.

### A Falco alert lands on the pod the Kubernetes dump describes

**Affects you if** you send Falco alerts and Kubernetes dumps.

Falco keyed an alert's container by its own name (`payments`); the Kubernetes dump keys the
pod it runs in as `namespace/pod`. The alert sat on a node of its own, and no route through
the pod was ever marked runtime-confirmed - so the runtime factor never raised a discovered
route's priority. An alert carrying `k8s.pod.name` and `k8s.ns.name` is now keyed as the dump
keys the pod; one without them keeps the container's name.

What to do: with more than one cluster, send Falco to `/ingest/falco?cluster=<name>`, the
name that cluster's dump is sent with. A topology written by hand that keyed a container as
Falco used to must key the pod as `namespace/pod` (see
[onboarding](manual/onboarding.md#4-identifier-correlation-the-make-or-break-detail)). The old
alert nodes stay until `GRAPH_TTL` prunes them, or start from an empty graph.

### Load balancers and databases from Custodian are keyed with their account

**Affects you if** you ingest Custodian bundles from more than one AWS account.

An RDS identifier and a load balancer's name are unique only within one account and Region, and
Custodian keyed both by name alone, as it keyed instances before 1.28.0. This release adds the
account; 1.28.3 adds the Region. Two accounts' `web-alb` were one
node: an internet-facing one in account A and an internal one in account B made a public load
balancer that led into B. Both now carry the bundle's `account_id`; buckets stay unscoped,
since their names are unique across AWS.

What to do: a data classification of a database must now name its account - `account` on the
record, or `?account=` for the whole report - or it no longer finds its database. Load
balancer and database nodes get new ids; the old ones stay until `GRAPH_TTL` prunes them, or
start from an empty graph.

---

## 1.28.1

### Roles no longer escalate through techniques only a user can use

**Affects you if** you ingest IAM data with roles that hold `iam:AttachUserPolicy`,
`iam:PutUserPolicy`, `iam:AddUserToGroup`, `iam:AttachGroupPolicy` or `iam:PutGroupPolicy`.

Those five act on the caller's own user or groups. A role has neither, so holding them lets it
grant power to users it cannot act as - it does not escalate. The engine drew `CAN_ESCALATE_TO`
account-admin at 0.9 for such roles, and `redteam` agreed with it, since AWS does allow the
actions. Both now skip those techniques for roles. A role that can also act as a user - by
minting its keys or setting its password - still escalates, through that technique.

What to do: the AWS connector's IAM pull is a complete snapshot and retracts the old edges at its
next run. An IAM dump you upload is a partial observation unless sent with `?snapshot=<scope>`,
so its old edges stay until `GRAPH_TTL` prunes them; re-send it with `?snapshot=` or start from
an empty graph.

### A guess never replaces a fact, and Custodian prices the instance → role step like the network feed

Since 1.28.0 Custodian and the network feed meet on the same instance and role, and both write
the `ASSUMES` step between them. Custodian used a flat 0.8 (0.4 when guessed); the network feed
prices it from `HttpTokens` (0.6 with IMDSv2 required, 0.9 otherwise). The last write won, so the
step depended on arrival order, and a Custodian guess could overwrite the network feed's stated
join at half its probability. Custodian now reads `MetadataOptions.HttpTokens` and prices the
step the same way (a guess at half of that), and every store keeps a stated edge when an
inferred one lands on it. Nothing to do: the next ingest of either feed rewrites the step.

---

## 1.28.0

### The same role, instance and cluster object is one node, and two that share a name are two

**Affects you if** you ingest Cloud Custodian bundles, Kubernetes dumps with namespaced Roles,
or Kubernetes dumps from more than one cluster.

Five identity errors produced wrong routes, three of them routes that do not exist:

- **Custodian keyed roles on their name**; the IAM, network and SSO feeds key them on their ARN.
  The same role was two nodes, and an escalation found by the IAM feed was out of reach of the
  instance Custodian found. Worse, an AWS role named like a Kubernetes ClusterRole - `admin`,
  `edit`, `view` - merged with it, and a namespace admin appeared to reach the account's S3 data.
  Roles are now keyed on their ARN.
- **Custodian read an instance's profile name as its role's name.** A profile named differently
  from its role - common with Terraform and CloudFormation - led the instance to a role nobody
  had defined, and its routes disappeared. The role now comes from `aws.iam-profile` resources
  in the bundle; without them it is guessed to share the profile's name, and that join is marked
  as inferred and weighs half (0.4 instead of 0.8).
- **Custodian keyed an instance without its account**, the network feed with it: the same
  instance was two nodes when both ran. It now takes the bundle's `account_id`.
- **A namespaced Role was keyed on its name.** A harmless `deployer` in one namespace became
  the `deployer` that can create pods in another, and inherited its route to cluster-admin.
  Roles are now keyed `namespace/name`; ClusterRoles keep their name.
- **Kubernetes ids carried no cluster.** Two clusters' `prod/web-sa` were one node, so a route
  could enter one cluster and end in another's cluster-admin. A dump sent with `?cluster=` is
  now keyed with it; one sent without keeps the ids it always had.

What to do:

1. **Add an `aws.iam-profile` policy to your Custodian bundle** (see
   [onboarding](manual/onboarding.md#cloud-custodian-cloud-inventory--iam)), or the joins from
   instances to roles are marked as inferred.
2. **More than one cluster: send each dump with `?cluster=<name>`,** and give the merge gate the
   same name - `cluster:` on the Action, `-cluster` on the CLI. A manifest sent under no name, or
   another one, meets nothing in the estate and passes as clean.
3. **Clear the nodes keyed the old way.** Custodian bundles and most Kubernetes dumps are partial
   observations, which nothing retracts by omission, so the old role, instance and service
   account nodes stay - with the wrong routes through them - until staleness pruning removes
   them. Set `GRAPH_TTL` to a few feed cycles (it removes what no source has reported within
   it), or start from an empty graph and ingest again.
4. **Routes through these nodes get new ids**, because a route's id is built from its nodes.
   Suppressions and tickets recorded on the old ids no longer match; triage those routes again.

---

## 1.27.2

### One CVE counts once in the risk figure

**Affects you if** you track the risk figures - a sensitive asset's compromise probability,
the chance that any is reached, the risk a what-if or a fix removes - or alert on them.

A CVE that a scanner reports on several packages of one image - Debian ships OpenSSL as
`libssl3` and `openssl`, glibc as `libc6` and `libc-bin` - was reached over several edges, and
the risk simulation drew each of them independently: two packages gave an attacker two chances
at one vulnerability, so a CVE at 50% counted as 75%. Every edge into a CVE now carries that
CVE as its shared cause (`weight_cause`), as a feed could always declare, and those edges hold
or fail together.

- Compromise probabilities, and with them the risk a fix removes, fall where one CVE spans
  several packages. Elsewhere they can move within their sampling noise: an edge into a CVE
  now draws from the CVE's random stream rather than its own.
- Path scores and priorities do not move: a route enters a CVE once. Each hop into a CVE now
  names it as its cause, and alternative routes carry the same.
- A `weight_cause` your feed sends still wins over the one inferred.

---

## 1.25.0

### P1 means "act now", and red-team verdicts move a route

**Affects you if** you triage by band (P1/P2/P3), read `priority` or `priorityLabel` from
the API or the MCP tools, or alert on P1 counts.

A route with a runtime alert into AdministratorAccess used to read P2: the blended priority
weighs exploitability at a third and could not reach P1 without a KEV entry. Now:

- **A fact about the route makes it P1**: a runtime alert on it, an asset open to anyone, a
  KEV weakness on a route an attacker is likely to complete, or a likely route (≥ 80%, on
  evidence rather than default weights) into a high-value asset. `priorityReason` (new)
  says which. Every P1 path sits at 70 plus 30% of its blended priority, so the band keeps
  an order and a natural P1 of 76 now reads 92.8.
- **Red-team and BAS verdicts re-band a route where paths are listed**
  (`attackPaths`, the dashboard, the MCP tools): confirmed → P1; refuted → P3, unless a
  runtime alert or open access contradicts the test - then it stays and says the evidence
  conflicts. The Priority recorded with a verdict, which grades the triage order, still
  contains none.
- **Expect more P1s** where routes are runtime-confirmed or tested; expect refuted routes
  at the bottom. The dashboard no longer re-sorts refuted routes itself.

### Corrected ATT&CK mapping

`AFFECTS` (a library has a CVE) and `DEPENDS_ON` (an image ships a library) no longer carry a
technique: they are facts about software, not attacker actions. An exploit is **T1190**
(initial access) until the attacker is inside, then **T1210** (lateral movement), and the
exposure before an exploit carries no technique of its own. `CAN_ESCALATE_TO` is
**T1098.003** (Account Manipulation: Additional Cloud Roles), no longer T1078.004. Anything
that stored or keyed on the old technique ids per hop will see different ones.

### Calibration reads that could not be trusted

`brier_recalibrated` is measured out of sample at every size - leave-one-out below 20
outcomes, where it was the in-sample fit and read a perfect 0.000 on a dozen points. Below 30
outcomes the Trust page headlines "Not enough outcomes yet" with the direction beside it, and
an AUC below its floor shows the counts it rests on instead of an interval.

**Action:** none; nothing to configure. Check anything that alerts on P1 counts or keys on
per-hop ATT&CK ids.

## 1.24.0

### The chart's bus authenticates and keeps its stream, and its database password is no longer shared

**Affects you if** you install with the Helm chart.

The chart's NATS accepted any client, so any pod that could reach it published events straight
into the graph - past the ingest webhook's signature check - or deleted the stream. It kept that
stream on an emptyDir, so a restart lost every queued event. And the bundled Postgres used the
password `perspective` on every install.

What changes on `helm upgrade`:

- **NATS requires a user and password.** The chart generates the password into a Secret of its
  own (`<release>-perspectivegraph-nats-auth`), gives it to the backend, and keeps it across
  upgrades. NATS and the backend both roll during the upgrade, and ingest pauses until both are
  up. An **external** NATS is untouched unless you set `nats.auth.user` and `nats.auth.password`
  (or `nats.auth.existingSecret`); the backend reads `NATS_USER`/`NATS_PASSWORD` in any
  deployment.
- **NATS is a StatefulSet with a 2 GiB volume** (`nats.persistence`). The upgrade replaces the
  Deployment, so events still queued in the old pod are lost this once - as every NATS restart
  lost them before. The volume needs a default StorageClass, as the bundled Postgres's already
  does; `nats.persistence.enabled: false` keeps the emptyDir.
- **`postgres.auth.password` defaults to empty.** A new install gets a random password. An
  existing one keeps the password in its Secret - `perspective` unless you set one - because
  Postgres reads it only when it first creates its data directory. To rotate it, `ALTER ROLE`
  in the database, then set `postgres.auth.password`.
- **`secrets.existingSecret` works for the bundled Postgres.** Its pod named the chart's own
  Secret, which does not exist when you bring yours, so it could not start. It now reads yours,
  as the backend always did.
- **`networkPolicy`**: only the backend may reach the bundled NATS and Postgres. Off by
  default, on in `values-production.yaml`; `backendFrom` also closes the backend to all but the
  dashboard and the peers you name.

**Action if you render with `helm template`** (Argo CD does): a render without the cluster
cannot read the existing Secrets, so it would draw new passwords on every sync - and a new
Postgres password locks the backend out of the database it already has. Before upgrading, set
`postgres.auth.password` to the current one (`perspective` if you never set it) and
`nats.auth.password`, or bring both through `secrets.existingSecret` and
`nats.auth.existingSecret`. An external Postgres now needs its password set explicitly there
too.

**Action to keep the old behaviour** (not recommended): `nats.auth.enabled: false`,
`nats.persistence.enabled: false`.

## 1.23.0

### The graph forgets what its sources stop reporting

**Affects you if** you ingest Trivy or Semgrep reports, run the AWS connector, or rely on
something staying in the graph after its source stopped listing it.

Until now the only way out of the graph was `GRAPH_TTL`, off by default, so a CVE fixed in an
image, an instance terminated or a role deleted stayed - with the attack paths through it -
until someone pruned. The engine now records who asserted each node and edge. When a source
that describes a scope *in full* sends that scope again, whatever it said before and no longer
says is withdrawn, once the whole ingest has landed. An element leaves the graph when no source
asserts it any more.

What changes:

- **Trivy** scans of an image by reference, **Semgrep** reports with `?repo=`, and the **AWS
  connector** (per account; the network per account and region) are complete snapshots
  without any change on your side. A fixed CVE disappears at the next scan.
- **Everything else is unchanged** unless you say so with `?snapshot=<scope>` on the ingest
  webhook - `?snapshot=cluster:prod` on a dump of the whole cluster. Name only what you
  really send in full: what the scope omits is removed.
- **A Trivy scan filtered by severity or fixability** is complete for its filter only. If
  one pipeline sends the same image filtered and another unfiltered, they now undo each
  other's findings: send the filtered one with `?snapshot=none`.
- **A pull request's scan never removes anything**, and `?snapshot=` together with
  `slug`/`sha`/`pr` is refused with `400`.
- **Elements already in the graph** when you upgrade are never removed this way - nothing
  recorded who sent them - only by `GRAPH_TTL`. To clean up leftovers from before, enable
  `GRAPH_TTL` for a cycle, or re-create the graph and let the feeds rebuild it.
- The Postgres graph gains a provenance table beside the parked edges
  (`<graph>._pg_provenance`, plus `_pg_removals`). It is created and filled on first
  write, under the graph's write lock, and needs no migration step. Every write now also
  records its origin, one row per element per source.
- With `ANALYZER_INCREMENTAL=true`, the analyzer re-reads the whole graph after any removal,
  on every replica.
- The Helm ingress now raises the nginx-based controllers' 1 MiB request-body limit to the
  32 MiB the backend accepts, for `/ingest` and `/gate` (`ingress.maxBodySize`). A body-size
  annotation you set yourself wins.

**Action to keep the old behaviour:** `GRAPH_SWEEP=false` (Helm `graph.sweep: false`): nothing
is removed except by `GRAPH_TTL`.

## 1.22.0

### The merge gate counts what the change adds, and writes nothing

**Affects you if** you run the merge gate - the GitHub Action, `perspectivegraph gate`, or
the Trivy plugin.

The gate used to count every critical path through an asset stamped with the commit. A pull
request that rescanned an image already in production, or re-rendered a deployment's
manifests, carried the commit onto assets that were on routes long before it - and every one
of those routes blocked it: in the demo lab, nine paths where the change itself opened two.
It now applies the report to a copy of the estate and counts only the routes the change
**opens or makes likelier**. The routes it merely touches are reported (`preexisting`) and
do not count. Nothing is written: the comparison runs on `POST /gate/impact`, on the API
port, with the bearer token.

What changes for a running pipeline:

- **Fewer red checks**, by design: the ones that remain are routes the change caused.
  `max-critical` now counts those.
- **Server mode no longer ingests the report.** The live graph does not record a pull
  request's scan unless you ask: `persist: true` (CLI `-persist`) sends it to the webhook
  after the verdict. The engine's own pull-request comments and commit status are driven by
  what is ingested, so they need `persist` - or the webhook step you already had.
- **Server mode needs `token`** for the comparison if API auth is on (the comparison is an
  authenticated API call, refused to anonymous callers on a public instance). `ingest` and
  `hmac-secret` are needed only with `persist` or `attribution: commit`.
- **Local mode** compares with the estate you give it. Add `base-reports` - the scan of what
  runs now - or the routes through the scanned image count as the change's, since the estate
  knows none of its findings.
- **A proxy in front of the API** must pass `/gate/` - the bundled dashboard nginx and the
  Helm ingress do - and let a report through: raise an ingress controller's 1 MiB body limit
  (ingress-nginx: `nginx.ingress.kubernetes.io/proxy-body-size: 32m`), as `/ingest` already
  needed.

**Action to keep the old behaviour:** `attribution: commit` (CLI `-attribution commit`). The
gate also falls back to it by itself - saying so in the log and in the `attribution` output -
when there is no report to compare, or the engine predates 1.22. A gate binary older than
1.22 under the new action runs per commit with a warning. `prVerdict` is unchanged.

### The engine's commit status and PR comments count what the gate counts

**Affects you if** the engine itself posts to your pull requests - `GITHUB_TOKEN` or
`GITLAB_TOKEN` set, with `REPO_ALLOWLIST`.

The commit status `perspectivegraph/attack-paths` and the PR/MR comments counted every critical
path through an asset stamped with the commit, like the gate before this release. They now
apply the gate's rule, comparing each analysis pass with the one before it. A route that is new,
or likelier, belongs to the pull-request commits on it that arrived in between. A route that was
already there when a commit arrived gets no comment and does not turn its status red, and the
status description says how many there were. A route that appears later through a commit's
assets belongs to the pull request that arrived with it. If none did, it counts against the
commits already on it, as "since this change arrived".

What changes:

- **Fewer red statuses and fewer comments**, by design, and the words change: "N critical
  attack path(s) opened or made likelier by this change". A commit already in the graph when
  the engine starts - after a restart or an upgrade - has no "before": every route through it
  counts, and the status says "in the graph before the engine was watching". That is the gate's
  rule for a commit the engine already holds.
- **Every commit on a route is judged**, not only the first one found on it. Under the new rule
  the first could be innocent and the route belong to the second.
- **A status is posted when it changes**, not re-posted on every analysis pass. GitHub keeps at
  most 1,000 statuses per commit and context.
- **Fixed:** with more than one tenant, one tenant's analysis pass posted `success` on another
  tenant's red commits, and the last route of a tenant closing never cleared its red status.

**Action to keep the old behaviour:** `PR_ATTRIBUTION=commit` (Helm `prAttribution: commit`),
which restores the old rule and wording. The three changes above stay.

## 1.21.0

Every probability the engine prints is recomputed under corrected rules, so the dashboard's
numbers move once on upgrade. Nothing needs configuring; what follows is what moves and
why, so a step in a trend line is not mistaken for a change in the estate.

### A fix is "verified" only when it protects something

**Affects you if** you read the `verified` badge on remediations, `verification` over
GraphQL, or `whatIf` results.

A fix's verification compared two simulations of 800 trials that drew their random numbers
independently, and called the fix verified when they differed by 0.05 points - against a
noise of about ±2.5. A fix cutting an edge that leads nowhere was verified about half the
time, and a what-if could show the risk *rising* after a cut. Both simulations now run the
same trials, so the difference is the cut's own effect: never negative, and exactly zero
when the cut protects nothing.

Verification also reads a new measure, `expectedReduction` - the drop in the expected
number of sensitive assets compromised - on `verification` and on `whatIf`. The old
`riskReductionPct` / `riskReduction` (P(any asset compromised)) stays, but it saturates:
while one asset is compromised in every trial it reads 0 for every other fix.

**Action: none.** Expect some fixes to turn from `verified` to `unverified`: those were
verified by noise. Every simulated figure also shifts once, within its sampling error,
because the random draws are new.

### An exposed sensitive asset is compromised only when it is open

**Affects you if** a crown jewel of yours is itself internet-exposed - a public-subnet
database, a VM with a public IP, a public bucket, a role anyone can assume.

Such an asset counted as compromised in every trial, which pinned the headline risk at
100% and zeroed every other fix's risk reduction - while the path list showed nothing for
it. Now:

- **Reachable** (`internet_exposed`: a database behind a password, a VM): not compromised
  by exposure alone; it counts when an edge reaches it. It is reported by a new CRITICAL
  invariant, `no-internet-exposed-sensitive-asset`: `invariantViolations` over GraphQL names
  the asset, and the dashboard counts it among the *Policy invariants broken*.
- **Open to anyone** (new property `public_access`: a bucket whose ACL lets anyone *read*,
  a role whose trust admits `"*"` without a condition): compromised as it stands, and now
  listed as a **direct-access path** - the asset alone, no steps, score 1, priority P1 -
  with a generated S3 public access block as its fix (a role gets a hint: its right trust
  policy names principals only you know). GraphQL: `AttackPath.directAccess`.

The Cloud Custodian collector now also treats an S3 grant to `AuthenticatedUsers` (any AWS
account in the world) as public, and a write-only public grant as exposed but not open. An
IAM trust admitting `"*"` under a `Condition` (e.g. `aws:PrincipalOrgID`) stays exposed but
not open.

**Action: none.** Expect the headline risk to drop if one exposed asset was pinning it at
100%, a new CRITICAL violation for each merely reachable one, and a P1 path for each open
one. Re-ingest Custodian and IAM output for the new property to appear.

### Credential-origin seeds count everywhere

**Affects you if** you run with `SEED_IAM_USERS=true`.

Only the path list started attacks from an identity whose credentials are assumed leaked;
the risk simulation, the alternative routes (`kShortestPaths`) and the database path finder
(`ANALYZER_DB_PATHS=true`) started from the internet alone, so that lens raised the path
count and left the risk figure untouched. They now agree. **Action: none;** with the lens
on, expect the risk figure to rise to include those routes.

### The attacker-profile figures are anchored on each hop's probability

**Affects you if** you read `mixtureScore`, `posteriorMean`, `scoreCiLow`/`scoreCiHigh`,
`profileScores`, `mixtureCompromiseProbability` or `profileCompromise`.

The mixture treated a hop's probability as the "criminal" profile's, so with the default
weak-attacker-heavy priors every figure was dragged below its inputs: a single hop at 0.9
read 0.78, and a two-hop CloudGoat route fell from 81% to 64% under a lens described as
adding correlation. The profiles are now anchored so that, averaged, they give back each
hop's own probability: one hop reads exactly its probability, and a path reads between its
independent score and its weakest hop. `ATTACKER_PROFILE_PRIORS` now changes the spread
between profiles, not the level. **Action: none;** expect these figures to rise toward
`score`. `score`, `priority` and the calibration grades are unaffected.

### Narrower credible bands, and two properties that finally add up

**Affects you if** you read `sensitivityLow`/`sensitivityHigh`, or your feeds set
`evidence_count` or `weight_cause` on edges.

- The risk figure's credible band carried about ±4 points of sampling noise whatever the
  inputs; it now measures the inputs alone, so bands narrow where the evidence is strong.
- `evidence_count` replaced the evidence a hop's basis carries instead of adding to it: a
  KEV hop with one sighting came out *less* certain than a guess. It now adds.
- Hops sharing a `weight_cause` count once, at the weakest, in the path score - as the
  risk simulation always sampled them - and set `correlatedHops`.
- Alternative routes (`kShortestPaths`) now carry the interval, mixture, upper bound and
  join provenance a critical path does.

**Action: none.**

## 1.20.0

### Ingest requests can be signed v2, and v1 can be turned off

**Affects you if** anything signs ingest requests itself - a script built on the MANUAL
recipe, a webhook, a CI step other than the gate.

The v1 signature (`X-PerspectiveGraph-Signature: sha256=…`) covers the body alone. The
repository and commit a report counts against travel in the query, so a captured request
could be replayed at any time, or its `?sha=` changed to put its findings - or its lack of
findings - on another commit. v2 (`X-PerspectiveGraph-Signature-V2` with
`X-PerspectiveGraph-Timestamp`) covers the time, method, path, parameters and body, and
each signature is accepted once within five minutes. The `gate` subcommand, the GitHub
Action and the Postman collection now send both.

**Action: none to keep working** - v1 stays accepted (`INGEST_HMAC_ACCEPT_V1=true`). To
close the hole: move your senders to v2 (MANUAL, "Authentication"), watch
`perspectivegraph_ingest_signatures_total{version="v1"}` stay at 0, then set
`INGEST_HMAC_ACCEPT_V1=false` (Helm: `ingest.hmacAcceptV1: false`). A proxy in front of
ingest must pass the path through unchanged: the path is signed.

### Large events are split, and the gate waits for the whole report

**Affects you if** you ingest large cluster or account dumps, or run the merge gate.

An event over one bus message (1 MiB on a default NATS) used to be refused at ingest with
a 502, so a large estate never reached the graph. It is now split into chunks. The ingest
response carries a `batch` id, and GraphQL `ingestBatch(id)` says when every chunk has
been applied; the gate waits for that and takes its verdict from a pass after it, because
a pass between two chunks would have seen part of the report.

**Action: none.** A gate older than 1.20 still works against this engine, as before -
without the wait.

### An edge waiting for its endpoint is parked, not redelivered

**Affects you if** your feeds send edges to assets another feed describes.

Such an edge used to send its whole event back for redelivery, eight times in about four
minutes, and then to the dead-letter stream. It is now parked and lands in the write
that brings its endpoint, from any feed or replica, for up to seven days.

**Action: none.** Expect fewer dead-lettered events. `perspectivegraph_graph_pending_edges`
counts what is parked, and the shipped `PerspectiveGraphPendingEdgesGrowing` alert fires
when it keeps rising - a feed naming assets nothing else describes.

### Reading a tenant no longer creates it; tenants share one connection pool

**Affects you if** you run several tenants, or sign users in with OIDC tenant claims.

A read under a tenant nobody had written used to create its graph, a pool of eight
database connections and an analyzer loop - so the number of tenants, not the operator,
set how many connections a replica needed. A never-written tenant now reads as an empty
graph, and all tenants' graphs share one pool of eight connections per replica.

**Action: none.** Size `max_connections` for eight graph connections per replica,
whatever the tenant count (plus the governance pool and the leader's connection).

### The auth-denial alert watches a new counter

**Affects you if** you loaded `deploy/observability/prometheus-alerts.yaml`.

`PerspectiveGraphAuthDenialSpike` matched `code=~"401|403"` on a counter that records only
status classes (`4xx`), so it could never fire. It now reads
`perspectivegraph_auth_denied_total`, which counts refused credentials on the API and on
ingest by reason.

**Action:** reload the alert rules.

### Smaller changes, no action

- `perspectivegraph healthz` - the container healthcheck - speaks HTTPS when the API
  serves TLS itself; it used to mark such a backend unhealthy. It verifies the listener
  against the process's own `TLS_CERT_FILE` and a name that certificate lists, so the
  certificate must carry a DNS name or IP address (any certificate a browser accepts does).
- The file-backed governance stores force their writes to disk. On macOS, where a sync is
  slow, importing many verdicts into the file store takes a few seconds longer.
- OIDC tokens signed ES256/ES384/ES512 are accepted, each only with a key of its curve.
- A node listed twice in a graph - duplicate vertices written by concurrent replicas
  before 1.19 - counts once in the risk simulation. It used to count twice: a compromise
  probability of 2 and an interval of NaN.
- A node written without a name no longer fails reading the whole graph on Apache AGE.

---

## 1.19.0

### The event stream keeps what is still to be processed, and nothing else

**Affects you if** you upgrade a deployment whose NATS already holds the `PERSPECTIVE`
stream - which is every upgrade.

The stream used to keep every event ever ingested: limits retention with no limit set, on
a volume nothing emptied. It now uses interest retention, so an event leaves as soon as the
backend acknowledges it, and `NATS_MAX_AGE` (default `168h`) drops one nobody drains. The
dead-letter stream keeps its events for the same `NATS_MAX_AGE`. The backend updates both
streams in place on its first start, and NATS then deletes every event already processed,
so the disk that history held is freed at once; events still waiting are kept and handled
as before, and nothing is replayed. Settings you made on the stream yourself - replicas,
above all, on a clustered NATS - are now kept: the backend used to reset them at every
start.

**Action: none, with two exceptions.**

- **A NATS older than 2.10** refuses to change a stream's retention, and the backend stops
  at startup with `stream configuration update can not change retention policy`. Upgrade
  NATS (the chart and Compose ship 2.15), or delete the stream and let the backend
  recreate it.
- **A consumer of your own on the stream** now holds events back: under interest
  retention an event stays until *every* consumer has acknowledged it. Remove consumers
  you no longer read from.

### A listener that cannot start now stops the process

**Affects you if** your logs from the previous version contain `http server failed`.

That line meant the listener named in it - `api`, `ingestion` or `metrics` - never served,
while the process stayed up without it. A taken port or an unreadable certificate now exits
with status 1 and the reason on the last line, and so does a bus connection that closes
for good or a consumer that stops.

**Action:** fix whatever the old log line named before upgrading, or the new version
crash-loops on it - which is the point: the old one was silently missing a port.

### Replicas no longer write the same asset twice

**Affects you if** you ran more than one backend replica against Apache AGE -
`values-ha.yaml`, or `backend.replicas` above 1.

AGE has no unique constraint, and replicas write concurrently, so two events naming the same
asset at the same moment could each create a vertex for it. Writes to a graph now take a
lock and converge on one vertex, but duplicates created before the upgrade stay: an update
reaches all of them, so they never go stale and the TTL pruner never removes them.

**Action:** check each tenant's graph (`perspective` is the default tenant's; others are
`perspective_<tenant>`):

```sql
LOAD 'age'; SET search_path = ag_catalog, "$user", public;
SELECT * FROM cypher('perspective', $$
  MATCH (n) WITH n.id AS id, count(*) AS copies WHERE copies > 1 RETURN id, copies
$$) AS (id agtype, copies agtype);
```

No rows: nothing to do. Rows: the graph is derived from the feeds, so the clean fix is to
rebuild it - take the backup (OPERATIONS §4), stop the backend,
[empty the graph](OPERATIONS.md#emptying-a-graph-and-removing-an-age-graph), start the backend,
and let the scanners and connectors re-ingest. Do not drop the graph for this: suppressions,
tickets and the audit log can be in its schema, and `drop_graph` deletes them too.

### An edge waiting for its endpoint no longer holds back the rest of its event

**Affects you if** your feeds send edges to assets another feed describes.

The graph refused such an edge until its endpoint arrived, and stopped the event there: the
edges listed after it waited too, and after eight redeliveries (about four minutes) went to
the dead-letter stream along with it. Now every node and every other edge is written, and
only the waiting edges are retried. **Action: none.** Expect fewer dead-lettered events and
routes that used to appear late, or not at all, to appear on the first pass.

### A request may run at most twenty heavy analyses

**Affects you if** a script asks for many what-ifs in one request - typically
`verification` across a whole `remediationPlan`, or
`attackPaths { remediations { verification } }`.

Each fix's verification, each `whatIf`, each `riskSimulation` with its own `iterations` or
`seed`, and each `kShortestPaths` search is a full computation over the graph, and the
query guard, which prices a document before it runs, cannot see how long a list will be. On
a 4,344-node estate, verification across a 75-fix plan did not finish in five minutes. A
request now runs the first twenty of them - identical ones count once - and the rest of
its heavy fields answer with an error saying so. At most half the cores run them at once;
a request that waits 20 s for one is told the server is busy.

**Action:** ask for one fix's proof at a time with the new argument,
`remediationPlan(title: "…") { verification { … } }`, or split the request.

### AI answers need a signed-in caller, and have a rate limit of their own

**Affects you if** you publish a read-only instance (`API_ANONYMOUS_ROLE=viewer`) with an
AI key configured, or several people share one client address.

`/ai/*` asked only for the viewer role, which a public instance gives every visitor - so
the operator paid for anyone's questions. Anonymous callers now get 403 whenever auth is on,
and `aiEnabled` answers `false` to them, so the dashboard hides the AI features. Every
caller is also limited by `AI_RATE_PER_MIN` (default 10 per client per minute).

**Action:** sign in to use the AI features on a published instance. If a team reaches the
backend through one address, set `TRUSTED_PROXY_CIDRS` so each person is a client of their
own, or raise `AI_RATE_PER_MIN`.

---

## 1.18.0

### A Trivy scan of an image archive now reaches the merge gate

**Affects you if** you scan images from an archive - `docker save`, then
`trivy image --input image.tar` - and run the merge gate.

Trivy reports an archive scan under its file path, and a path matches no workload. The
image's libraries and CVEs arrived joined to nothing, the commit still counted as
analysed, and the gate answered **clean** on routes that ran through that image. The
collector now names the image by the tag the archive was saved with, which Trivy records
in the report, so those routes count.

**Action: none - but expect pull requests that used to pass to fail.** They were passing
because the scan was never connected to the workload, not because the change was safe.
An archive saved by image ID carries no tag and still cannot be joined; save it under the
reference you deploy (`docker save name:tag`), or scan the image by reference.

---

## 1.17.0

### The Kubernetes feed can now put a commit on the merge gate

**Affects you if** you post cluster dumps to `/ingest/k8s` *with* `?slug=&sha=`, and you
run the merge gate.

Those parameters used to be ignored by this collector: the gate blocks when a node on a
path carries the commit, and only the scanner feeds stamped one - so a pull request that
changed a manifest, which is how most routes open, could not turn the check red, while a
dependency bump could. The dump now stamps the objects it contains, so those routes count.

**Action: none, unless you were already sending those parameters.** If you were, and the
dump is a snapshot of the live cluster rather than what the pull request renders, the gate
will start attributing the whole snapshot to that commit. Drop the parameters for snapshot
feeds; keep them for `helm template` / `kustomize build` output of the commit under test.
Objects the dump only references (`cluster-admin`, a ServiceAccount named by a binding)
are never stamped.

---

## 1.12.7

### The chart could not install at all, and now can

**Affects you if** you ever tried `helm install` with the default values. It failed, and
this release is the fix.

The bundled database and broker pods declared `runAsNonRoot: true` without a `runAsUser`,
and every image the chart deployed leaves `USER` unset - which is root. The kubelet refuses
that combination outright:

```
container has runAsNonRoot and image will run as root
```

Both pods sat in `CreateContainerConfigError` and the backend waited behind them in
`Init:0/2` forever. CI never saw it because it rendered the templates and checked them
against the restricted Pod Security Standard - which they passed - and never installed
them. `make chart-install` now stands up a kind cluster and installs the chart with default
values on two Kubernetes versions, so this class of failure cannot return silently.

**Action: none, if you were using the bundled database** - it could not have been running,
so there is nothing to migrate. An install pointed at your own PostgreSQL+AGE was never
affected.

### `postgres.image` is now a map, not a string

**Affects you if** you override the bundled database image, typically as
`--set postgres.image=...` in a pipeline. It now follows the same shape as the backend and
dashboard images:

```yaml
postgres:
  image:
    repository: ghcr.io/luiacuaniello/perspectivegraph-postgres
    tag: "" # empty = the chart's appVersion
```

A string value now fails to render rather than being ignored, which is the safe direction.

### The bundled demo database is built here instead of pulled

The image moves from `apache/age:release_PG17_1.7.0` to
`ghcr.io/luiacuaniello/perspectivegraph-postgres`, built from `deploy/postgres/Dockerfile`:
the same PostgreSQL 17 and Apache AGE 1.7.0, on Alpine instead of Debian, signed with
cosign and carrying an SBOM and provenance like the other two.

**Action: none.** The postgres uid is deliberately kept at 999, the Debian value, so an
existing `docker compose` volume is read by the new image unchanged - this was tested by
writing a graph with the old image and reading it back with the new one. On Kubernetes
`PGDATA` moves to a subdirectory of the mount, which no running cluster can notice for the
reason in the first note.

Why bother, for a demo: `apache/age` is not stale - it is the official `postgres:17-trixie`
image plus the extension - but its Debian base carried fourteen criticals, **thirteen of
them perl and libxml2 with no fix published in any version**, so no rebuild by anyone would
have cleared them. Alpine ships no perl. The chart's report goes from 430 findings to 4.

### NATS moves to the scratch image

Same server, same version, no Linux userland around it - which was twenty of that image's
twenty-three findings. **Action: none** unless you run the compose stack with a custom
health check for NATS: there is no shell in the image to run one, and `docker-compose.yml`
now waits for the broker with a busybox container instead.

---

## 1.12.5

### The chart refuses to publish an unauthenticated instance

`service.type` is now a value, defaulting to `ClusterIP`, and `LoadBalancer` or `NodePort`
is guarded exactly like the ingress: the chart refuses to render either without a
credential. It is offered on purpose - without it, exposing the backend meant patching the
Service by hand, which no guard in the chart could see. Nothing changes for an install
that leaves it at `ClusterIP`.

The dashboard also carries a banner, not dismissible, whenever `/auth/config` reports that
no credential is required. It is what covers the exposure a chart cannot see - a patched
Service, a hand-written Ingress - and it appears in `make demo` too, which runs open by
design.


**Affects you if** you install the Helm chart with `ingress.enabled: true` and have not
configured a credential. `helm upgrade` will refuse to render rather than apply.

Enabling the ingress is the moment an install becomes reachable, and this chart's ingress
routes both `/graphql` — this environment's map of how to breach it — and `/ingest`, the
write side that decides what the engine reasons over. The backend has always refused to
start unauthenticated under `PG_ENV=production`, but that gate only fires for an operator
who declared production; an install left on the demo default was reachable and open, with
nothing but a startup warning that scrolls past in a log.

The chart now fails to render in that combination. Set one of:

```yaml
auth:
  apiTokens: "s3cr3t:admin"        # or oidc.jwksUrl with issuer and audience
ingest:
  hmacSecret: "another-secret"     # or hmacSecrets for per-tenant keys
```

Credentials supplied through `secrets.existingSecret` satisfy the guard: the chart cannot
read a secret's contents, so an operator using one is trusted rather than blocked.

If an open instance is the point — a public read-only demo — say so explicitly:

```yaml
ingress:
  allowUnauthenticated: true
```

Nothing changes for an install with `ingress.enabled: false`, which is the default, or for
`make demo` and Docker Compose, which bind to 127.0.0.1 only.

## 1.12.4

### The bundled demo database moves to PostgreSQL 17

**Affects you if** you run the bundled database - `make demo`, `docker compose`, or a Helm
install left on `postgres.enabled: true`. An install pointed at your own PostgreSQL+AGE is
unaffected, and that is what production should be doing anyway.

The image moves from `apache/age:release_PG16_1.6.0` to `release_PG17_1.7.0`. **A
PostgreSQL major version cannot read the previous major's data directory**, so an existing
demo volume will not start under it. The data is derived - the graph is rebuilt by
re-ingesting - so the fix is to drop the volume:

```bash
docker compose --profile app down --volumes
make demo
```

On Kubernetes, delete the PVC before upgrading if you were using the bundled database.

Why bother, for a demo: the older image carried 19 critical and 191 high advisories, and
it is what Artifact Hub scans and reports on the chart's page. The newer one is 14 and 97.
Nothing there is in code this project ships - both first-party images scan clean - but a
default install deploying it is a default install answering for it. Thirteen of the
remaining critical findings have no fix available from Debian in any version.

The NATS image moves with it, from 2.12.11 to 2.14.6. That one was entirely ours to fix:
all thirteen of its findings had upstream fixes, and the new image is clean of criticals.
No action is needed - NATS reads no persistent state in this deployment.

## 1.12.1

### The chart installs the app version it was built with, not `latest`

**Affects you if** you install the Helm chart without setting `backend.image.tag` or
`frontend.image.tag` - which is the default.

Both defaulted to `latest`. A chart is a versioned, signed artefact that was tested
against one build of the application, and `latest` floats: chart 1.12.0 would deploy
whatever image had been pushed most recently, which is not necessarily the one it
declares. The default is now empty, and an empty tag resolves to the chart's own
`appVersion`.

Concretely, `helm install` with defaults moves from `…/perspectivegraph:latest` to
`…/perspectivegraph:v1.12.1`. If you were relying on `latest` to pick up new images
without touching your values, set it back explicitly:

```yaml
backend:
  image:
    tag: latest
```

Better, pin a digest - `tag: "vX.Y.Z@sha256:…"` - which is what
[OPERATIONS](OPERATIONS.md) asks for in production and what the release publishes.

There was a second, quieter consequence. Artifact Hub scans the images a chart deploys
and publishes the report on the chart's page; with a floating tag it was scanning
something other than the release.

## 1.11.2

A security release. Three behaviours changed, each of them a control that now refuses
something it used to allow. All three are silent in the sense that nothing crashes - so if
one applies to you and you do not act, the effect is a feature quietly not working.

### Forge writes need `REPO_ALLOWLIST`

**Affects you if** `GITHUB_TOKEN` or `GITLAB_TOKEN` is set and you are not in dry-run.

PR comments, the merge-gate commit status and remediation PRs now write **only** to
repositories you name. The destination was previously read from an ingested node property
(`repo_slug`), which means it was chosen by whoever can post an event - and the ingest
endpoint is reachable by every scanner holding the shared HMAC key. A `success` commit
status in a repository where this check is *required* opens a merge gate, so this was worth
closing at the cost of a required setting.

Set it to the repositories that are yours, as exact slugs or an owner wildcard:

```bash
REPO_ALLOWLIST=acme/payments-api,acme/*
```

With it empty, every real write is refused. You will see this once at start-up:

```
forge token set but REPO_ALLOWLIST is empty: every PR comment, commit status and
remediation PR will be refused
```

and one line per refusal, naming the repository it declined (`pr comment refused:
repository not allowed`). `POST /remediation/pr` answers `422` naming the setting. Dry-run
is exempt - it makes no outbound call - so a demo keeps printing what it would post.

### `POST /ingest/events` rejects labels outside the ontology

**Affects you if** you hand-author events with a label or edge type that is not in the
documented vocabulary, **and** you run the in-memory graph backend.

The vocabulary was already enforced by the Apache AGE store, so an AGE deployment saw no
change; the in-memory backend accepted any string, and those values reached code that
assumes a closed set - including the prompt the AI layer builds. The check moved to the
ingest door and to the single writer into the graph.

A rejected request answers `400` and names the value:

```
outside the ontology: node "n": unknown label "MyCustomThing"
```

Map your events onto the labels and edge types listed in
[the manual](manual/how-it-works.md#the-ontology). If you need a value that is not there, open an issue - adding one
is a minor release, and a local string that only worked on one backend was never portable.

### An `apps`-scoped principal can no longer act outside its applications

**Affects you if** any token or OIDC claim carries an `apps` allowlist. A principal without
one is unaffected, and that is most deployments.

Suppressions, tickets and validations are keyed by attack-path id and were filtered by
tenant alone, while the path reads behind them were already filtered by application. So a
principal scoped to one application could suppress a path belonging to another - hiding a
real finding from the team that owns it. Those boards are now filtered, and a write against
a path outside the caller's applications answers `404 attack path not found (or out of your
scope)`.

If a scoped principal of yours legitimately needs a wider view, widen its `apps` claim; if
it needs the whole tenant, drop the claim.

One thing deliberately did **not** change: the tenant-wide calibration and
precision/recall aggregates are still tenant-wide. They measure the engine rather than any
application, name no path or asset, and GraphQL serves the same numbers - so scoping only
the REST board would have been a control in name only. It is written up in the
[threat model](THREAT-MODEL.md).
