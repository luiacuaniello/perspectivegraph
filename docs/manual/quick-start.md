# Quick start

*Part of the [PerspectiveGraph manual](../MANUAL.md).* Running the stack, feeding it sample data, and seeing the first attack path.

**See it in ~90 seconds** - bring up the stack, seed it, and watch the
findings correlate into the top ranked attack path with its fix. It needs Docker, `curl` and
`jq`, and leaves the dashboard at <http://localhost:3000>:

```bash
make demo
```

Nothing is compiled: it runs the **published, signed release images**
([`docker-compose.demo.yml`](../../docker-compose.demo.yml) overrides the three services that
would otherwise be built), so there is no Go or Node toolchain to install and no wait -
measured at 23 seconds from an empty image cache. `make demo-build` is the same demo from
your working tree, for when you are changing the code.

**Or step by step (everything in containers):** start the published images, feed the sample
sources, which correlate into attack paths, and open <http://localhost:3000>:

```bash
make up-demo
make seed
```

`make up-full` in place of `make up-demo` builds the images from this tree instead. Either way
it is the whole stack - Postgres+AGE, the Go backend with the event bus inside it, and the
nginx-served dashboard on **:3000** (which proxies `/graphql` to the backend).
`make down` removes the containers and keeps the data for the next start; `make down-data`
deletes the data too. Do that before you connect an account of your own, or the sample's routes
stay beside yours. All ports bind to `127.0.0.1`; the backend runs
non-root on a read-only rootfs with every Linux capability dropped (see
[Container & compose hardening](security.md#container--compose-hardening)). The dashboard ships
**light & dark themes** - a header toggle (☀️/🌙) that remembers your choice and
follows the OS preference on first load.

**Or run the backend/frontend on the host (dev loop).** `make up` starts Postgres+AGE alone;
`make up-search` in its place also starts the optional OpenSearch index. `make run-backend` runs
the Go backend with the event bus inside it, whose stream is in `.data/nats`, and
`make run-frontend` the dashboard on Vite. Those two stay in the foreground, so give each a
terminal of its own. `make seed` then feeds the sample scanner output:

```bash
make up
make run-backend
make run-frontend
make seed
```

`make seed` posts eight sources - an infra/identity context, a Trivy report
(dependency CVEs), CI build provenance (image ↔ repository), supply-chain
provenance (cosign, SLSA, SBOM), a Semgrep report (SAST weaknesses), a Cloud
Custodian export (cloud infra/identity), a Falco runtime alert, and
data-classification findings (which assets hold sensitive data). They **correlate** into
multiple ranked attack paths to sensitive assets, for example:

- **Trivy** → `internet LB → container → image → log4j → Log4Shell → admin IAM role`
- **Semgrep** → `internet LB → container → image → repo → command-injection → customers PII DB`
- **Custodian** → `public ALB → EC2 → assumes admin role → S3 PII bucket`

The **Falco** alert on the payments container flips the paths through it to
⚡ *runtime-confirmed* (actively exploited, ranked first) for 24 hours. The **policy engine**
flags forbidden shapes (e.g. *internet → sensitive asset*), and each path carries
generated **remediation** (a NetworkPolicy, Terraform or a script that cuts one edge).
