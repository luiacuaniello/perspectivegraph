# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

This file is generated from commit subjects, so it says *what* changed in one line.
When a release needs you to **do** something - set a new variable, change a request you
send - that is in [docs/UPGRADING.md](docs/UPGRADING.md). Read it before upgrading; a
version absent from it needs no action.

## [1.45.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.44.1...v1.45.0) (2026-12-31)


### Features

* an all-clear, a fix and a verdict say no more than is known ([#553](https://github.com/luiacuaniello/perspectivegraph/issues/553)) ([4eff11e](https://github.com/luiacuaniello/perspectivegraph/commit/4eff11e5d74b9c7e0eff4b6a7c91347c2aede3a3))
* **deploy:** make installs, upgrades and alerts do what the manual says ([#539](https://github.com/luiacuaniello/perspectivegraph/issues/539)) ([6e0a155](https://github.com/luiacuaniello/perspectivegraph/commit/6e0a1556058e1e3c53a16ba9b3d874729e4fce0f))
* **graph:** lose no report, and let go of what is no longer true ([#540](https://github.com/luiacuaniello/perspectivegraph/issues/540)) ([b59227c](https://github.com/luiacuaniello/perspectivegraph/commit/b59227cc55dcd7ce391ca665efc6ad4324ce43f6))


### Bug Fixes

* **aws:** ask again for the account, and sign with no ended session ([#535](https://github.com/luiacuaniello/perspectivegraph/issues/535)) ([caddb59](https://github.com/luiacuaniello/perspectivegraph/commit/caddb598b680f898430eb4606cace8865fa7c3f5))
* **aws:** read one-statement policies, and on EKS the Region you set ([#537](https://github.com/luiacuaniello/perspectivegraph/issues/537)) ([474d7cf](https://github.com/luiacuaniello/perspectivegraph/commit/474d7cf1788881ff0f9cc0ce40dd139ded7e36a1))
* **dashboard:** let an SSO sign-in finish, and say when one has expired ([#538](https://github.com/luiacuaniello/perspectivegraph/issues/538)) ([0544ef9](https://github.com/luiacuaniello/perspectivegraph/commit/0544ef972975f08543e9a289517692dbfa1688b1))

## [1.44.1](https://github.com/luiacuaniello/perspectivegraph/compare/v1.44.0...v1.44.1) (2026-12-23)


### Bug Fixes

* **gate:** judge what a plan uses and does not hold as unknown ([#532](https://github.com/luiacuaniello/perspectivegraph/issues/532)) ([47f0e91](https://github.com/luiacuaniello/perspectivegraph/commit/47f0e91181ae58e8875c4daa267b4aeaa1606b8c))
* **gate:** list interfaces whose addresses a plan does not show ([#520](https://github.com/luiacuaniello/perspectivegraph/issues/520)) ([74d3430](https://github.com/luiacuaniello/perspectivegraph/commit/74d34302522cfe8684df42518e7745c9a5d9d143))
* **gate:** read more of what a plan's Elastic IPs and interfaces reach ([#518](https://github.com/luiacuaniello/perspectivegraph/issues/518)) ([37f279c](https://github.com/luiacuaniello/perspectivegraph/commit/37f279c0daff086033d2ef89f4225b35b5bdf9f1))

## [1.44.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.43.4...v1.44.0) (2026-12-18)


### Features

* keep new graphs in plain tables, deprecate Apache AGE ([#489](https://github.com/luiacuaniello/perspectivegraph/issues/489)) ([b176201](https://github.com/luiacuaniello/perspectivegraph/commit/b176201425bc75f468750c67aed760ce90338d17))


### Bug Fixes

* **deps:** serve the dashboard with nginx 1.31.11 for six nginx CVEs ([03a8940](https://github.com/luiacuaniello/perspectivegraph/commit/03a8940a606e09d12923614337eda21fc93a24d2))
* **gate:** read more of an instance's network interfaces ([#516](https://github.com/luiacuaniello/perspectivegraph/issues/516)) ([93694ef](https://github.com/luiacuaniello/perspectivegraph/commit/93694efcf1f29b61f9880cb568a8b2d997a294a6))
* **gate:** read more of what a Terraform plan gives an instance ([#514](https://github.com/luiacuaniello/perspectivegraph/issues/514)) ([9f994e5](https://github.com/luiacuaniello/perspectivegraph/commit/9f994e50893ea56460699985a60807dcf7153851))

## [1.43.4](https://github.com/luiacuaniello/perspectivegraph/compare/v1.43.3...v1.43.4) (2026-12-16)


### Bug Fixes

* build with Go 1.27.5 and NATS 2.15.4 for six stdlib advisories ([#506](https://github.com/luiacuaniello/perspectivegraph/issues/506)) ([7deeb0a](https://github.com/luiacuaniello/perspectivegraph/commit/7deeb0a7431242bd815ef3a17a6a3fe15f3ba236))
* **gate:** read a list the provider plans as it was as unknown ([#494](https://github.com/luiacuaniello/perspectivegraph/issues/494)) ([9367a61](https://github.com/luiacuaniello/perspectivegraph/commit/9367a6139e469a4bb1589ddba5e03e9cb416c363))
* **gate:** read more of what a Terraform plan leaves to apply ([#496](https://github.com/luiacuaniello/perspectivegraph/issues/496)) ([5ecb2fa](https://github.com/luiacuaniello/perspectivegraph/commit/5ecb2fa2d06be7693528f027e2294070189450c1))

## [1.43.3](https://github.com/luiacuaniello/perspectivegraph/compare/v1.43.2...v1.43.3) (2026-12-10)


### Bug Fixes

* **gate:** read what AWS and the provider add to a Terraform plan ([#490](https://github.com/luiacuaniello/perspectivegraph/issues/490)) ([1469335](https://github.com/luiacuaniello/perspectivegraph/commit/14693359be7d6b1dbdad9d077df260c5b1394b57))

## [1.43.2](https://github.com/luiacuaniello/perspectivegraph/compare/v1.43.1...v1.43.2) (2026-12-09)


### Bug Fixes

* guard every GraphQL transport, name audit gaps, close gate passes ([#482](https://github.com/luiacuaniello/perspectivegraph/issues/482)) ([5c950e5](https://github.com/luiacuaniello/perspectivegraph/commit/5c950e51579d98764d1a9e1f68eb0ed71e9c05ea))
* settle every Terraform read, serve GraphQL with our own transport ([#487](https://github.com/luiacuaniello/perspectivegraph/issues/487)) ([e7ff269](https://github.com/luiacuaniello/perspectivegraph/commit/e7ff269a718c00c7799e28f8ec83d84bdee450a4))

## [1.43.1](https://github.com/luiacuaniello/perspectivegraph/compare/v1.43.0...v1.43.1) (2026-12-07)


### Bug Fixes

* **gate:** bound reference following in the Terraform plan reader ([#478](https://github.com/luiacuaniello/perspectivegraph/issues/478)) ([02aba2c](https://github.com/luiacuaniello/perspectivegraph/commit/02aba2c0ae3e996443bb5aff4758f5330ed18e9a))
* **gate:** read plans in the compute pool and close false passes ([#480](https://github.com/luiacuaniello/perspectivegraph/issues/480)) ([610128d](https://github.com/luiacuaniello/perspectivegraph/commit/610128d9dd72d1cbcc69e4928cee285dd0b2717d))

## [1.43.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.42.1...v1.43.0) (2026-12-05)


### Features

* a new logo - the v of the wordmark narrows to a node ([#467](https://github.com/luiacuaniello/perspectivegraph/issues/467)) ([e85fac8](https://github.com/luiacuaniello/perspectivegraph/commit/e85fac82dcbc4f61501b4684c9ad627aba4bfb42))
* **compose:** run the event bus inside the backend ([#473](https://github.com/luiacuaniello/perspectivegraph/issues/473)) ([3b4c8da](https://github.com/luiacuaniello/perspectivegraph/commit/3b4c8da89abc15b64898ad46c2d8e4f06723a142))
* parallel risk simulation, graph paging and a stricter merge gate ([#469](https://github.com/luiacuaniello/perspectivegraph/issues/469)) ([8af3b67](https://github.com/luiacuaniello/perspectivegraph/commit/8af3b67a99afbe4fb6f9e25d75933cb9c7a43199))
* per-tenant analysis, audit chains, graph on tables, embedded NATS ([#472](https://github.com/luiacuaniello/perspectivegraph/issues/472)) ([b536fe5](https://github.com/luiacuaniello/perspectivegraph/commit/b536fe5041f7dc3de02372911644e7c715c946c1))
* shared graph version, set-based AGE writes, gate lane, tracing ([#470](https://github.com/luiacuaniello/perspectivegraph/issues/470)) ([994de79](https://github.com/luiacuaniello/perspectivegraph/commit/994de79eec6a8a51374e9b5f26f201205d564e7d))


### Bug Fixes

* **dashboard:** no "leaning" clause before there is a lean ([#466](https://github.com/luiacuaniello/perspectivegraph/issues/466)) ([faf81fc](https://github.com/luiacuaniello/perspectivegraph/commit/faf81fc447b855455c89dc0542d0d859c91d4dc6))

## [1.42.1](https://github.com/luiacuaniello/perspectivegraph/compare/v1.42.0...v1.42.1) (2026-12-02)


### Bug Fixes

* **deps:** ship nginx 1.31.10 and take cross-spawn 7.1.2 ([#464](https://github.com/luiacuaniello/perspectivegraph/issues/464)) ([7f08876](https://github.com/luiacuaniello/perspectivegraph/commit/7f08876beea55be8b6ec4216f5cff47cc295adad))

## [1.42.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.41.0...v1.42.0) (2026-11-30)


### Features

* KubeHound lab for the k8s collector, and the RBAC fixes it found ([#455](https://github.com/luiacuaniello/perspectivegraph/issues/455)) ([5e08938](https://github.com/luiacuaniello/perspectivegraph/commit/5e0893899bd21f8492fef1d6262b30f292096343))

## [1.41.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.40.0...v1.41.0) (2026-11-28)


### Features

* commit verdict page, keyboard triage, other routes, ATT&CK card ([#453](https://github.com/luiacuaniello/perspectivegraph/issues/453)) ([fdea681](https://github.com/luiacuaniello/perspectivegraph/commit/fdea68107e3f924b86dd55f543005907cd4e2c71))

## [1.40.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.39.5...v1.40.0) (2026-11-25)


### Features

* show which release the engine runs ([#448](https://github.com/luiacuaniello/perspectivegraph/issues/448)) ([6bafdfc](https://github.com/luiacuaniello/perspectivegraph/commit/6bafdfc02444fbd0c43da9c297dfc4d25ab47e07))


### Bug Fixes

* **deps:** serve the dashboard with nginx 1.31.9 for ten nginx CVEs ([b4339e6](https://github.com/luiacuaniello/perspectivegraph/commit/b4339e628f8d500fd5bf69227539b1fde8f6117d))

## [1.39.5](https://github.com/luiacuaniello/perspectivegraph/compare/v1.39.4...v1.39.5) (2026-11-19)


### Bug Fixes

* **deps:** ship NATS 2.15.3, built with Go 1.27.4 for GO-2026-6859 ([#437](https://github.com/luiacuaniello/perspectivegraph/issues/437)) ([d7e78ea](https://github.com/luiacuaniello/perspectivegraph/commit/d7e78eaabbe153ca48005d521d84e549fb1cb36c))

## [1.39.4](https://github.com/luiacuaniello/perspectivegraph/compare/v1.39.3...v1.39.4) (2026-11-14)


### Bug Fixes

* **api:** show an app-scoped caller only its own crown jewels ([#418](https://github.com/luiacuaniello/perspectivegraph/issues/418)) ([8d27bba](https://github.com/luiacuaniello/perspectivegraph/commit/8d27bba37675c6c1c853020a0672470821d14c86))
* build with Go 1.27.4 for the net/http advisory GO-2026-6859 ([#423](https://github.com/luiacuaniello/perspectivegraph/issues/423)) ([16839bb](https://github.com/luiacuaniello/perspectivegraph/commit/16839bb55d280285f4e7bea341ee61f14ec7d942))
* **security:** secure defaults for the chart, the stores and tenants ([#424](https://github.com/luiacuaniello/perspectivegraph/issues/424)) ([6840ba7](https://github.com/luiacuaniello/perspectivegraph/commit/6840ba77bb73521d46dbec46d5837e42f0dffdba))

## [1.39.3](https://github.com/luiacuaniello/perspectivegraph/compare/v1.39.2...v1.39.3) (2026-11-10)


### Bug Fixes

* **caddy:** build the single-VM Caddy with klauspost/compress 1.20.4 ([#416](https://github.com/luiacuaniello/perspectivegraph/issues/416)) ([3a45e86](https://github.com/luiacuaniello/perspectivegraph/commit/3a45e86c5f1c0d5c77c9262ea965bcd72439c3c3))

## [1.39.2](https://github.com/luiacuaniello/perspectivegraph/compare/v1.39.1...v1.39.2) (2026-10-28)


### Bug Fixes

* **security:** refuse v1 ingest signatures by default ([#389](https://github.com/luiacuaniello/perspectivegraph/issues/389)) ([2f5938e](https://github.com/luiacuaniello/perspectivegraph/commit/2f5938eaa835d2190dc4dd620d1156c80d4e7207))
* **security:** require the tenant claim and refuse weak store keys ([#393](https://github.com/luiacuaniello/perspectivegraph/issues/393)) ([48cc5cf](https://github.com/luiacuaniello/perspectivegraph/commit/48cc5cf54d6e83266057643936e5a4ca0cb798a7))

## [1.39.1](https://github.com/luiacuaniello/perspectivegraph/compare/v1.39.0...v1.39.1) (2026-10-24)


### Bug Fixes

* escape asset names in generated fixes, refresh image bases ([#377](https://github.com/luiacuaniello/perspectivegraph/issues/377)) ([e34f7d6](https://github.com/luiacuaniello/perspectivegraph/commit/e34f7d643dcccfab53df2d0391f489dc18d56ce4))
* key search and history reads by the normalized tenant ([#379](https://github.com/luiacuaniello/perspectivegraph/issues/379)) ([1c944ff](https://github.com/luiacuaniello/perspectivegraph/commit/1c944ffe871f1cf0bb2412c8e14ae7fe7a73ab6e))

## [1.39.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.38.3...v1.39.0) (2026-10-21)


### Features

* **ci:** add a GitLab merge-request gate template ([#366](https://github.com/luiacuaniello/perspectivegraph/issues/366)) ([539655b](https://github.com/luiacuaniello/perspectivegraph/commit/539655b64342f52b9e7e8027a73777ad4c3af7bc))

## [1.38.3](https://github.com/luiacuaniello/perspectivegraph/compare/v1.38.2...v1.38.3) (2026-10-21)


### Bug Fixes

* build with Go 1.27.3 for the crypto/x509 advisory GO-2026-6809 ([#374](https://github.com/luiacuaniello/perspectivegraph/issues/374)) ([ada08e5](https://github.com/luiacuaniello/perspectivegraph/commit/ada08e549c6fc1908a192bb98b9706ed63fad83d))

## [1.38.2](https://github.com/luiacuaniello/perspectivegraph/compare/v1.38.1...v1.38.2) (2026-10-19)


### Bug Fixes

* **dashboard:** build on nginx alpine-slim, clearing two High CVEs ([#367](https://github.com/luiacuaniello/perspectivegraph/issues/367)) ([0ca4419](https://github.com/luiacuaniello/perspectivegraph/commit/0ca441978e6b12ec89b32b82ac737ef0a5ecabc6))

## [1.38.1](https://github.com/luiacuaniello/perspectivegraph/compare/v1.38.0...v1.38.1) (2026-10-14)


### Bug Fixes

* **chart:** take NATS 2.15.1, and build on distroless Debian 13 ([#356](https://github.com/luiacuaniello/perspectivegraph/issues/356)) ([bc58ae5](https://github.com/luiacuaniello/perspectivegraph/commit/bc58ae5517e783815b189b3c8ea7d884678a6e45))

## [1.38.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.37.0...v1.38.0) (2026-10-12)


### Features

* **mcp:** say what each tool returns, and page through the routes ([#354](https://github.com/luiacuaniello/perspectivegraph/issues/354)) ([9166af9](https://github.com/luiacuaniello/perspectivegraph/commit/9166af9844f24fc92c7b3f0ae4c923cd451a87ce))

## [1.37.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.36.0...v1.37.0) (2026-10-10)


### Features

* **cli:** help and version, and a running engine names its release ([#352](https://github.com/luiacuaniello/perspectivegraph/issues/352)) ([e289ab4](https://github.com/luiacuaniello/perspectivegraph/commit/e289ab444d5a1fa57f6267ee6dc05a17d99c2c08))


### Bug Fixes

* **vm:** build the single-VM Caddy with golang.org/x/net 0.60.0 ([#350](https://github.com/luiacuaniello/perspectivegraph/issues/350)) ([e271cdc](https://github.com/luiacuaniello/perspectivegraph/commit/e271cdcb0b52c1198ae5f8b2107b27cca332bb79))

## [1.36.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.35.1...v1.36.0) (2026-10-09)


### Features

* **chart:** run the database under CloudNativePG ([#338](https://github.com/luiacuaniello/perspectivegraph/issues/338)) ([3a887ac](https://github.com/luiacuaniello/perspectivegraph/commit/3a887ac730fc9ad84d9b9bbe6980e909509ab49e))
* **connector:** read the Kubernetes cluster the engine runs in ([#341](https://github.com/luiacuaniello/perspectivegraph/issues/341)) ([484bcfd](https://github.com/luiacuaniello/perspectivegraph/commit/484bcfd597f1741f462c22085f26c743f9eaa141))
* deploy the AWS read-only role, generate the chart's credentials, sign ingests from the CLI ([#340](https://github.com/luiacuaniello/perspectivegraph/issues/340)) ([5dccf39](https://github.com/luiacuaniello/perspectivegraph/commit/5dccf39fccc73f275f80175f715ea16cf735a5a9))
* production on one machine (make prod-init) and live AWS reads f… ([#342](https://github.com/luiacuaniello/perspectivegraph/issues/342)) ([e459320](https://github.com/luiacuaniello/perspectivegraph/commit/e4593203ad93a6fda7846816cda2b8766494f26a))

## [1.35.1](https://github.com/luiacuaniello/perspectivegraph/compare/v1.35.0...v1.35.1) (2026-10-09)


### Bug Fixes

* **go:** build with Go 1.27.2, which fixes eleven standard library vu… ([#334](https://github.com/luiacuaniello/perspectivegraph/issues/334)) ([7d23c0c](https://github.com/luiacuaniello/perspectivegraph/commit/7d23c0ce017164c558829f100b0859640e77f2ec))

## [1.35.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.34.0...v1.35.0) (2026-10-08)


### Features

* **gate:** read load balancers, ECS, API Gateway, EKS and network ACLs in Terraform plans ([#331](https://github.com/luiacuaniello/perspectivegraph/issues/331)) ([eccea60](https://github.com/luiacuaniello/perspectivegraph/commit/eccea601f7c89a5eaf266c93bff2740706b091fd))


### Bug Fixes

* **gate:** judge a Terraform plan with the network it does not describe ([#329](https://github.com/luiacuaniello/perspectivegraph/issues/329)) ([16673eb](https://github.com/luiacuaniello/perspectivegraph/commit/16673eb86dae71b715344c9015dfe397cccb2fa3))

## [1.34.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.33.1...v1.34.0) (2026-10-07)


### Features

* **gate:** judge a Terraform plan before it is applied ([#327](https://github.com/luiacuaniello/perspectivegraph/issues/327)) ([19cf306](https://github.com/luiacuaniello/perspectivegraph/commit/19cf3069051cc9e9a9f6ca037b3e50cdc6141206))

## [1.33.1](https://github.com/luiacuaniello/perspectivegraph/compare/v1.33.0...v1.33.1) (2026-10-07)


### Bug Fixes

* **dashboard:** say the AWS lab records are the project's own, not checks of the viewer's account ([#324](https://github.com/luiacuaniello/perspectivegraph/issues/324)) ([a353009](https://github.com/luiacuaniello/perspectivegraph/commit/a353009df01530fc22631dd984b2d61c2e50ae17))

## [1.33.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.32.0...v1.33.0) (2026-10-07)


### Features

* **remediation:** suggest closing a Lambda function anyone can invoke ([#316](https://github.com/luiacuaniello/perspectivegraph/issues/316)) ([34843ff](https://github.com/luiacuaniello/perspectivegraph/commit/34843ff3b8db7e7ea7029770d7f9b5604ea82060))


### Bug Fixes

* **remediation:** never suggest an empty fix for an open Lambda function ([#323](https://github.com/luiacuaniello/perspectivegraph/issues/323)) ([0f188e3](https://github.com/luiacuaniello/perspectivegraph/commit/0f188e3fae1f2a652d156b4352f17f745cf68d41))

## [1.32.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.31.0...v1.32.0) (2026-10-05)


### Features

* **dashboard:** show how this version's rules were checked against AWS ([#315](https://github.com/luiacuaniello/perspectivegraph/issues/315)) ([ff36d30](https://github.com/luiacuaniello/perspectivegraph/commit/ff36d3056404a6bf82b9650cfab1215d7e2a707c))
* **helm:** add a values schema ([#310](https://github.com/luiacuaniello/perspectivegraph/issues/310)) ([45aa54e](https://github.com/luiacuaniello/perspectivegraph/commit/45aa54e8d79b570eb519fddcb88339d49470b75b))


### Bug Fixes

* **ingestion:** read the account's S3 Block Public Access, as S3 applies it ([#314](https://github.com/luiacuaniello/perspectivegraph/issues/314)) ([76882f9](https://github.com/luiacuaniello/perspectivegraph/commit/76882f9305fea32b06682c1d5dff52ef121dbd8b))

## [1.31.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.30.0...v1.31.0) (2026-10-04)


### Features

* **ingestion:** read API Gateway, the front door of serverless code ([#309](https://github.com/luiacuaniello/perspectivegraph/issues/309)) ([cc5cf64](https://github.com/luiacuaniello/perspectivegraph/commit/cc5cf64e51de2243a88f4b7c635cbb675f17c716))

## [1.30.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.29.1...v1.30.0) (2026-10-03)


### Features

* **connector:** read load balancers, the way into most AWS estates ([#307](https://github.com/luiacuaniello/perspectivegraph/issues/307)) ([8575d03](https://github.com/luiacuaniello/perspectivegraph/commit/8575d03113a59d57bce1f705b97e178c2e16a5b0))

## [1.29.1](https://github.com/luiacuaniello/perspectivegraph/compare/v1.29.0...v1.29.1) (2026-10-02)


### Bug Fixes

* **ingestion:** judge bucket and function policies the way AWS does, checked on a real account ([#300](https://github.com/luiacuaniello/perspectivegraph/issues/300)) ([3e6a458](https://github.com/luiacuaniello/perspectivegraph/commit/3e6a458fb99ba6ec367fdaaf97c34db6a06a3f78))

## [1.29.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.28.3...v1.29.0) (2026-10-02)


### Features

* **ingestion:** add GitHub OIDC trusts, port-aware exposure, the EKS-to-AWS bridge, and S3, Lambda and ECS entry points ([#298](https://github.com/luiacuaniello/perspectivegraph/issues/298)) ([9f90934](https://github.com/luiacuaniello/perspectivegraph/commit/9f909340e7a22c475a5654c32146d93ea6beff3c))

## [1.28.3](https://github.com/luiacuaniello/perspectivegraph/compare/v1.28.2...v1.28.3) (2026-10-02)


### Bug Fixes

* **ingestion:** read NotAction, never let a conditional Deny hide an escalation, and key Custodian stores by Region ([#296](https://github.com/luiacuaniello/perspectivegraph/issues/296)) ([8250cdf](https://github.com/luiacuaniello/perspectivegraph/commit/8250cdf99b29b0f3a0b59d7337c18149cca12a6a))

## [1.28.2](https://github.com/luiacuaniello/perspectivegraph/compare/v1.28.1...v1.28.2) (2026-10-02)


### Bug Fixes

* **ingestion:** key SBOM packages, Falco alerts and Custodian load balancers like the other sources ([#294](https://github.com/luiacuaniello/perspectivegraph/issues/294)) ([b84b3e1](https://github.com/luiacuaniello/perspectivegraph/commit/b84b3e15cf051dabd36db728de718340f6fbfc68))

## [1.28.1](https://github.com/luiacuaniello/perspectivegraph/compare/v1.28.0...v1.28.1) (2026-10-01)


### Bug Fixes

* **ingestion:** roles no longer escalate through user techniques, and a guess never replaces a fact ([#291](https://github.com/luiacuaniello/perspectivegraph/issues/291)) ([9d75b92](https://github.com/luiacuaniello/perspectivegraph/commit/9d75b92124aba8fd0cf79959c33d922c468f218b))

## [1.28.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.27.2...v1.28.0) (2026-10-01)


### Features

* **ingestion:** key every identity the way the other sources do, and tell clusters apart ([#288](https://github.com/luiacuaniello/perspectivegraph/issues/288)) ([08f7dc9](https://github.com/luiacuaniello/perspectivegraph/commit/08f7dc964388e976fa3123795bbd564f51e9ac2e))

## [1.27.2](https://github.com/luiacuaniello/perspectivegraph/compare/v1.27.1...v1.27.2) (2026-10-01)


### Bug Fixes

* **analyzer:** count one CVE once in the risk figure, wherever a scanner reports it ([#282](https://github.com/luiacuaniello/perspectivegraph/issues/282)) ([c1aa78e](https://github.com/luiacuaniello/perspectivegraph/commit/c1aa78ea37c69ac8ee3e7926e62271667a23e1e4))

## [1.27.1](https://github.com/luiacuaniello/perspectivegraph/compare/v1.27.0...v1.27.1) (2026-09-30)


### Bug Fixes

* **site:** axe on a phone found every wide table scrollable but unreachable by keyboard, and ([87a37d9](https://github.com/luiacuaniello/perspectivegraph/commit/87a37d9276be249b29a1bc97a1137181c967a86d))

## [1.27.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.26.0...v1.27.0) (2026-09-30)


### Features

* **dashboard:** show the predictions waiting for an outcome, and open tooltips on a tap ([#278](https://github.com/luiacuaniello/perspectivegraph/issues/278)) ([3d7fc62](https://github.com/luiacuaniello/perspectivegraph/commit/3d7fc62401e9499390ac787925399d6377615277))


### Bug Fixes

* **dashboard:** the info tooltips never opened on an iPhone. They showed on hover and focus, ([3d7fc62](https://github.com/luiacuaniello/perspectivegraph/commit/3d7fc62401e9499390ac787925399d6377615277))

## [1.26.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.25.1...v1.26.0) (2026-09-30)


### Features

* **dashboard:** an Accuracy page that reads in order, a list by asse… ([#273](https://github.com/luiacuaniello/perspectivegraph/issues/273)) ([d52416f](https://github.com/luiacuaniello/perspectivegraph/commit/d52416fcd6f8f586d27c785761766a7a96d7baac))

## [1.25.1](https://github.com/luiacuaniello/perspectivegraph/compare/v1.25.0...v1.25.1) (2026-09-27)


### Bug Fixes

* **dashboard:** the path detail passes WCAG 2.2 AA again, and the colours a read-only demo hides are checked too ([#266](https://github.com/luiacuaniello/perspectivegraph/issues/266)) ([657ebb0](https://github.com/luiacuaniello/perspectivegraph/commit/657ebb01547e0c5754ae124a3163eac893189cba))

## [1.25.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.24.0...v1.25.0) (2026-09-26)


### Features

* a live attack is P1, a red-team verdict moves a route, and the path detail reads as a kill chain ([#263](https://github.com/luiacuaniello/perspectivegraph/issues/263)) ([336dc48](https://github.com/luiacuaniello/perspectivegraph/commit/336dc4868c3e71b21ab593ff8960610889c4335e))


### Bug Fixes

* the audit log says when a shutdown abandons its queue, and two timing tests stop failing on a busy runner ([#265](https://github.com/luiacuaniello/perspectivegraph/issues/265)) ([7e402fc](https://github.com/luiacuaniello/perspectivegraph/commit/7e402fc6f48304ba16ec451855512af6ce5da820))

## [1.24.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.23.0...v1.24.0) (2026-09-26)


### Features

* the chart authenticates its bus, keeps its stream, and stops sharing one database password ([#261](https://github.com/luiacuaniello/perspectivegraph/issues/261)) ([176a22e](https://github.com/luiacuaniello/perspectivegraph/commit/176a22e4fbbc08bf66af4f07c902a0e13dc3dd03))

## [1.23.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.22.0...v1.23.0) (2026-09-26)


### Features

* forget what a source stops reporting, and let the Helm ingress pass scanner reports ([#259](https://github.com/luiacuaniello/perspectivegraph/issues/259)) ([bd31abf](https://github.com/luiacuaniello/perspectivegraph/commit/bd31abfa78e051217399bd40f9612e0a391bad67))

## [1.22.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.21.0...v1.22.0) (2026-09-26)


### Features

* the merge gate and the engine's PR feedback count the routes a change opens ([#257](https://github.com/luiacuaniello/perspectivegraph/issues/257)) ([c2bbec6](https://github.com/luiacuaniello/perspectivegraph/commit/c2bbec6d2d2745a1da59af3c3bb46280979f14b6))

## [1.21.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.20.0...v1.21.0) (2026-09-25)


### Features

* prove fixes on common random numbers, and score exposure, seeds and attacker profiles consistently ([#255](https://github.com/luiacuaniello/perspectivegraph/issues/255)) ([a635260](https://github.com/luiacuaniello/perspectivegraph/commit/a635260f33455af633b0968053733fa9cd92bd6f))

## [1.20.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.19.0...v1.20.0) (2026-09-25)


### Features

* split large events, park edges until their nodes arrive, and si… ([#253](https://github.com/luiacuaniello/perspectivegraph/issues/253)) ([58182a0](https://github.com/luiacuaniello/perspectivegraph/commit/58182a04cead8a950a781d33e63c72bcacfa5e89))

## [1.19.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.18.1...v1.19.0) (2026-09-24)


### Features

* a bounded event bus, event writes in one locked transaction, and a budget for heavy API analyses ([#251](https://github.com/luiacuaniello/perspectivegraph/issues/251)) ([25a4f0e](https://github.com/luiacuaniello/perspectivegraph/commit/25a4f0e138e01269b74a4be631dc603ac23f4a97))

## [1.18.1](https://github.com/luiacuaniello/perspectivegraph/compare/v1.18.0...v1.18.1) (2026-09-22)


### Bug Fixes

* **dashboard:** meet WCAG 2.2 AA contrast and keyboard access, and keep it that way ([#247](https://github.com/luiacuaniello/perspectivegraph/issues/247)) ([e0055dd](https://github.com/luiacuaniello/perspectivegraph/commit/e0055ddb15eda767446b8aee753b645f42e19831))

## [1.18.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.17.0...v1.18.0) (2026-09-22)


### Features

* install the merge gate as a Trivy plugin ([#246](https://github.com/luiacuaniello/perspectivegraph/issues/246)) ([19bddba](https://github.com/luiacuaniello/perspectivegraph/commit/19bddba33ecfa5f6d18a46e15595ef048fef61ae))


### Bug Fixes

* **dashboard:** say what the page is when a link to it is shared ([#244](https://github.com/luiacuaniello/perspectivegraph/issues/244)) ([6762f90](https://github.com/luiacuaniello/perspectivegraph/commit/6762f90808bfb003ffe3eda67b94f23a5f80c291))
* **gate:** join Trivy archive scans to their workload, and read a report from stdin in local mode ([#243](https://github.com/luiacuaniello/perspectivegraph/issues/243)) ([0f84b4c](https://github.com/luiacuaniello/perspectivegraph/commit/0f84b4c3ddfa022adc74a1ee4e84c59812536728))

## [1.17.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.16.1...v1.17.0) (2026-09-19)


### Features

* **ingest:** let a pull request's manifests put its commit on the merge gate ([#234](https://github.com/luiacuaniello/perspectivegraph/issues/234)) ([106cf86](https://github.com/luiacuaniello/perspectivegraph/commit/106cf8645ed58c06d1aa438ba61df1bc92ce78f6))

## [1.16.1](https://github.com/luiacuaniello/perspectivegraph/compare/v1.16.0...v1.16.1) (2026-09-17)


### Bug Fixes

* **chart:** rewrite the README Artifact Hub shows, and correct what it got wrong ([#232](https://github.com/luiacuaniello/perspectivegraph/issues/232)) ([e4d2808](https://github.com/luiacuaniello/perspectivegraph/commit/e4d280831e874cefc6c53d501237f2325462408e))

## [1.16.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.15.0...v1.16.0) (2026-09-17)


### Features

* **auth:** add GET /auth/me so the dashboard disables writes a role cannot make ([#229](https://github.com/luiacuaniello/perspectivegraph/issues/229)) ([eecde22](https://github.com/luiacuaniello/perspectivegraph/commit/eecde22a362886a2c0aff3f9232e501903caf7cb))

## [1.15.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.14.4...v1.15.0) (2026-09-17)


### Features

* **dashboard:** top navigation, readable type, honest read-only controls ([#227](https://github.com/luiacuaniello/perspectivegraph/issues/227)) ([ccbd534](https://github.com/luiacuaniello/perspectivegraph/commit/ccbd5340f46d8db8baf154191be7deef82176d23))

## [1.14.4](https://github.com/luiacuaniello/perspectivegraph/compare/v1.14.3...v1.14.4) (2026-09-16)


### Bug Fixes

* **deploy:** move NATS to 2.14.7, clearing its two medium advisories ([#224](https://github.com/luiacuaniello/perspectivegraph/issues/224)) ([70d7ce9](https://github.com/luiacuaniello/perspectivegraph/commit/70d7ce902789813a0e80d4bd7b25b60ee1d2df9c))

## [1.14.3](https://github.com/luiacuaniello/perspectivegraph/compare/v1.14.2...v1.14.3) (2026-09-16)


### Bug Fixes

* **deploy:** keep a published instance's rate limit and lockout per visitor ([#221](https://github.com/luiacuaniello/perspectivegraph/issues/221)) ([acaf4cd](https://github.com/luiacuaniello/perspectivegraph/commit/acaf4cd8a3ab941dd53bdcbf9cfdf0a9eafd8c41))

## [1.14.2](https://github.com/luiacuaniello/perspectivegraph/compare/v1.14.1...v1.14.2) (2026-09-16)


### Bug Fixes

* **dashboard:** usable attack paths on a phone, calm read-only notice ([#219](https://github.com/luiacuaniello/perspectivegraph/issues/219)) ([94923d2](https://github.com/luiacuaniello/perspectivegraph/commit/94923d24eb8f735c05a30436111db18ffb40e3a9))

## [1.14.1](https://github.com/luiacuaniello/perspectivegraph/compare/v1.14.0...v1.14.1) (2026-09-16)


### Bug Fixes

* **auth:** a published instance must not ask a visitor to sign in ([#217](https://github.com/luiacuaniello/perspectivegraph/issues/217)) ([e90573e](https://github.com/luiacuaniello/perspectivegraph/commit/e90573ee5f66c47f28e6f382768c610ba20db87e))

## [1.14.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.13.3...v1.14.0) (2026-09-16)


### Features

* **auth:** publish an instance read-only, enforced by the backend ([#215](https://github.com/luiacuaniello/perspectivegraph/issues/215)) ([0c54d02](https://github.com/luiacuaniello/perspectivegraph/commit/0c54d02bbd13e7b2572e82d0b4e6dd5e94e27247))

## [1.13.3](https://github.com/luiacuaniello/perspectivegraph/compare/v1.13.2...v1.13.3) (2026-09-15)


### Bug Fixes

* **mcp:** describe every tool parameter, and make the server listable ([#211](https://github.com/luiacuaniello/perspectivegraph/issues/211)) ([80a6848](https://github.com/luiacuaniello/perspectivegraph/commit/80a684894e1d577ca17909b1b33960def7601b50))

## [1.13.2](https://github.com/luiacuaniello/perspectivegraph/compare/v1.13.1...v1.13.2) (2026-09-15)


### Bug Fixes

* **mcp:** tell an agent search is off instead of reporting no matches ([#209](https://github.com/luiacuaniello/perspectivegraph/issues/209)) ([7eae37d](https://github.com/luiacuaniello/perspectivegraph/commit/7eae37d0f7341fd57a7bc3b24cfdb23c694ff15c))

## [1.13.1](https://github.com/luiacuaniello/perspectivegraph/compare/v1.13.0...v1.13.1) (2026-09-14)


### Bug Fixes

* **validation:** take the diagnosis's claims about order from discrimination ([#202](https://github.com/luiacuaniello/perspectivegraph/issues/202)) ([13fd819](https://github.com/luiacuaniello/perspectivegraph/commit/13fd8196e8746743a4d016bd48e394f135668ecd))

## [1.13.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.12.7...v1.13.0) (2026-09-14)


### Features

* **validation:** grade the ranking, and stop calling an uninformative score well-calibrated ([#198](https://github.com/luiacuaniello/perspectivegraph/issues/198)) ([821a8a7](https://github.com/luiacuaniello/perspectivegraph/commit/821a8a77a2574537b88c76edee720bb528acbd8e))

## [1.12.7](https://github.com/luiacuaniello/perspectivegraph/compare/v1.12.6...v1.12.7) (2026-09-07)


### Bug Fixes

* **ci:** the chart install test must build every image, not just the database ([#193](https://github.com/luiacuaniello/perspectivegraph/issues/193)) ([8d426dc](https://github.com/luiacuaniello/perspectivegraph/commit/8d426dcba2dcaf81ebe6398768776e8768ca6db2))
* **helm:** the chart could not install, and the database it ships is now built here ([#191](https://github.com/luiacuaniello/perspectivegraph/issues/191)) ([e716793](https://github.com/luiacuaniello/perspectivegraph/commit/e7167938c7eaca74221fb2ae46a7b8777c3b67d1))

## [1.12.6](https://github.com/luiacuaniello/perspectivegraph/compare/v1.12.5...v1.12.6) (2026-09-07)


### Bug Fixes

* guard the other way out of the cluster, and say so on the page ([#189](https://github.com/luiacuaniello/perspectivegraph/issues/189)) ([bca5d4f](https://github.com/luiacuaniello/perspectivegraph/commit/bca5d4feb9878b849c50c1f4c9883615522fcaef))

## [1.12.5](https://github.com/luiacuaniello/perspectivegraph/compare/v1.12.4...v1.12.5) (2026-09-07)


### Bug Fixes

* **helm:** refuse to publish an unauthenticated instance ([#187](https://github.com/luiacuaniello/perspectivegraph/issues/187)) ([6518baa](https://github.com/luiacuaniello/perspectivegraph/commit/6518baa6e9f023228245cb939f720716c3ddd8b8))

## [1.12.4](https://github.com/luiacuaniello/perspectivegraph/compare/v1.12.3...v1.12.4) (2026-09-04)


### Bug Fixes

* **deps:** patch the third-party images, and watch them from now on ([#176](https://github.com/luiacuaniello/perspectivegraph/issues/176)) ([c2abce6](https://github.com/luiacuaniello/perspectivegraph/commit/c2abce65883c1c43d2e7f6ca0f9ac599b7b90441))

## [1.12.3](https://github.com/luiacuaniello/perspectivegraph/compare/v1.12.2...v1.12.3) (2026-09-04)


### Bug Fixes

* **action:** bring the description under the Marketplace ceiling ([#174](https://github.com/luiacuaniello/perspectivegraph/issues/174)) ([bcc5375](https://github.com/luiacuaniello/perspectivegraph/commit/bcc537598d440659b983fd53bc83869104a1a56d))

## [1.12.2](https://github.com/luiacuaniello/perspectivegraph/compare/v1.12.1...v1.12.2) (2026-09-04)


### Bug Fixes

* **helm:** pin the one image the chart still trusted by tag ([#172](https://github.com/luiacuaniello/perspectivegraph/issues/172)) ([8e34d1e](https://github.com/luiacuaniello/perspectivegraph/commit/8e34d1ea55e71c3e4de834ea26175dd4c27dfc78))

## [1.12.1](https://github.com/luiacuaniello/perspectivegraph/compare/v1.12.0...v1.12.1) (2026-09-04)


### Bug Fixes

* **helm:** install the app version the chart declares, and scan what it deploys ([#169](https://github.com/luiacuaniello/perspectivegraph/issues/169)) ([d8cf57a](https://github.com/luiacuaniello/perspectivegraph/commit/d8cf57a98235b175624851957e057270e788191d))

## [1.12.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.11.2...v1.12.0) (2026-09-04)


### Features

* run the demo from published images, and give the chart a page ([#167](https://github.com/luiacuaniello/perspectivegraph/issues/167)) ([4853a79](https://github.com/luiacuaniello/perspectivegraph/commit/4853a798f01fc1c517363dfe7297d23ccf11a354))

## [1.11.2](https://github.com/luiacuaniello/perspectivegraph/compare/v1.11.1...v1.11.2) (2026-09-03)


### Bug Fixes

* **security:** harden the five findings of the offensive self-assessment ([#161](https://github.com/luiacuaniello/perspectivegraph/issues/161)) ([62c46b0](https://github.com/luiacuaniello/perspectivegraph/commit/62c46b0bc45e424b8c6bffabf2956f9f76975a0d))

## [1.11.1](https://github.com/luiacuaniello/perspectivegraph/compare/v1.11.0...v1.11.1) (2026-09-02)


### Bug Fixes

* **deps:** bump golang.org/x/crypto, and let Dependabot see indirect … ([#158](https://github.com/luiacuaniello/perspectivegraph/issues/158)) ([4ac13af](https://github.com/luiacuaniello/perspectivegraph/commit/4ac13afba57d2080dfa1679d6a852848c7d6d8be))

## [1.11.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.10.0...v1.11.0) (2026-08-28)


### Features

* require a DCO sign-off, and gate dependency licences ([#152](https://github.com/luiacuaniello/perspectivegraph/issues/152)) ([66a2c69](https://github.com/luiacuaniello/perspectivegraph/commit/66a2c69aef0d241dfe05875fffec47528f0fa8a9))

## [1.10.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.9.0...v1.10.0) (2026-08-27)


### Features

* make the brute-force lockout survive a restart ([#150](https://github.com/luiacuaniello/perspectivegraph/issues/150)) ([aeb3f95](https://github.com/luiacuaniello/perspectivegraph/commit/aeb3f953ae61dc83f6ec44f53f9313c60e9478d5))

## [1.9.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.8.0...v1.9.0) (2026-08-27)


### Features

* map SSO groups to roles, and publish the Helm chart ([#147](https://github.com/luiacuaniello/perspectivegraph/issues/147)) ([b0ce98e](https://github.com/luiacuaniello/perspectivegraph/commit/b0ce98e83fadaedd12d99fa1b2d4b49fc39e4650))

## [1.8.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.7.0...v1.8.0) (2026-08-27)


### Features

* ingest a multi-account AWS estate, and make the HA profile real ([#145](https://github.com/luiacuaniello/perspectivegraph/issues/145)) ([1a203aa](https://github.com/luiacuaniello/perspectivegraph/commit/1a203aa2b0cb44d9218f95d6ee8b94cc640a5cc4))

## [1.7.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.6.0...v1.7.0) (2026-08-27)


### Features

* run on managed PostgreSQL, bound the audit log, and state the s… ([#143](https://github.com/luiacuaniello/perspectivegraph/issues/143)) ([15be8ff](https://github.com/luiacuaniello/perspectivegraph/commit/15be8fffd89fddde6d848bbe460495502efca6d1))


### Bug Fixes

* an append after a full prune restarted the sequence at 1 and broke the ([15be8ff](https://github.com/luiacuaniello/perspectivegraph/commit/15be8fffd89fddde6d848bbe460495502efca6d1))

## [1.6.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.5.1...v1.6.0) (2026-08-12)


### Features

* **frontend:** redesign the dashboard around the answer, and fix the ids that leave it ([#136](https://github.com/luiacuaniello/perspectivegraph/issues/136)) ([d93ef3c](https://github.com/luiacuaniello/perspectivegraph/commit/d93ef3ce1ac4b656cd0c00c116c15b97334d3e97))

## [1.5.1](https://github.com/luiacuaniello/perspectivegraph/compare/v1.5.0...v1.5.1) (2026-08-09)


### Bug Fixes

* stop attacker-suppressible audit records, restore sealed logging, harden the web surface ([#131](https://github.com/luiacuaniello/perspectivegraph/issues/131)) ([b97c6a7](https://github.com/luiacuaniello/perspectivegraph/commit/b97c6a7e94312a1bd4b422780a9364ab9035f2fd))

## [1.5.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.4.3...v1.5.0) (2026-08-09)


### Features

* move governance state to Postgres and close two DoS/auth findings ([#129](https://github.com/luiacuaniello/perspectivegraph/issues/129)) ([7f2598b](https://github.com/luiacuaniello/perspectivegraph/commit/7f2598b2f3732c7c01c91c4651eb720664b14dbc))

## [1.4.3](https://github.com/luiacuaniello/perspectivegraph/compare/v1.4.2...v1.4.3) (2026-08-08)


### Bug Fixes

* refuse malformed k8s specs; make the chart admissible and self-healing ([#125](https://github.com/luiacuaniello/perspectivegraph/issues/125)) ([e8ac1ef](https://github.com/luiacuaniello/perspectivegraph/commit/e8ac1ef78cff1124ab51cce181f661ad0327560c))

## [1.4.2](https://github.com/luiacuaniello/perspectivegraph/compare/v1.4.1...v1.4.2) (2026-08-07)


### Bug Fixes

* **ci:** pick the binary for the runner's platform, not always linux ([#123](https://github.com/luiacuaniello/perspectivegraph/issues/123)) ([7061342](https://github.com/luiacuaniello/perspectivegraph/commit/7061342b8e86be78273e35d0647c45520a3274e0))

## [1.4.1](https://github.com/luiacuaniello/perspectivegraph/compare/v1.4.0...v1.4.1) (2026-08-07)


### Bug Fixes

* **gate:** a failed estate read is not a clean build ([#121](https://github.com/luiacuaniello/perspectivegraph/issues/121)) ([20da918](https://github.com/luiacuaniello/perspectivegraph/commit/20da918a25c643ade5cd14c51656776d13ab54d6))

## [1.4.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.3.1...v1.4.0) (2026-08-07)


### Features

* **gate:** answer in the runner, with no deployment ([#119](https://github.com/luiacuaniello/perspectivegraph/issues/119)) ([1cab800](https://github.com/luiacuaniello/perspectivegraph/commit/1cab800c3835fe0ba3fd472c722cc2ab7565e91c))

## [1.3.1](https://github.com/luiacuaniello/perspectivegraph/compare/v1.3.0...v1.3.1) (2026-08-07)


### Bug Fixes

* **ci:** report unknown as unknown, and automate the floating major tag ([#117](https://github.com/luiacuaniello/perspectivegraph/issues/117)) ([b74cb44](https://github.com/luiacuaniello/perspectivegraph/commit/b74cb4402fb293e8d2848c30b3ca3fb2c641346b))

## [1.3.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.2.1...v1.3.0) (2026-08-07)


### Features

* **ci:** block pull requests on attack paths, and say when nobody looked ([#115](https://github.com/luiacuaniello/perspectivegraph/issues/115)) ([5e2c531](https://github.com/luiacuaniello/perspectivegraph/commit/5e2c5312616fac9a28b915f54808e9c7a4a1a112))

## [1.2.1](https://github.com/luiacuaniello/perspectivegraph/compare/v1.2.0...v1.2.1) (2026-08-07)


### Bug Fixes

* **frontend:** fix the two real lint findings and gate the build at zero warnings ([#113](https://github.com/luiacuaniello/perspectivegraph/issues/113)) ([87b092b](https://github.com/luiacuaniello/perspectivegraph/commit/87b092bcd253f66366d65148d1aa31357864550d))

## [1.2.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.1.0...v1.2.0) (2026-08-06)


### Features

* **metrics:** let METRICS_ADDR move /metrics off the API port ([#110](https://github.com/luiacuaniello/perspectivegraph/issues/110)) ([fb8a40e](https://github.com/luiacuaniello/perspectivegraph/commit/fb8a40e99bb3872e1d9fa07264eb904e5427b4c6))

## [1.1.0](https://github.com/luiacuaniello/perspectivegraph/compare/v1.0.0...v1.1.0) (2026-08-05)


### Features

* read secrets from files, close the deploy-config drift, and make health honest ([#107](https://github.com/luiacuaniello/perspectivegraph/issues/107)) ([2938d70](https://github.com/luiacuaniello/perspectivegraph/commit/2938d70d8eaf75ca6ea5a528efd375f9f726a327))

## [1.0.0](https://github.com/luiacuaniello/perspectivegraph/compare/v0.9.4...v1.0.0) (2026-08-03)


### Features

* bound the abuse detectors, make verdict writes O(1), and close a GraphQL DoS ([#105](https://github.com/luiacuaniello/perspectivegraph/issues/105)) ([f0ce9b5](https://github.com/luiacuaniello/perspectivegraph/commit/f0ce9b54e92061fb061b3d5bdb402fb9e7049112))
* say what the board was built from, harden the ingest boundary, … ([#103](https://github.com/luiacuaniello/perspectivegraph/issues/103)) ([f5f7f7b](https://github.com/luiacuaniello/perspectivegraph/commit/f5f7f7bcf6dcd10ea9082589851a1ed6f7391bf6))

## [0.9.4](https://github.com/luiacuaniello/perspectivegraph/compare/v0.9.3...v0.9.4) (2026-08-03)


### Bug Fixes

* **analyzer:** stop shortID collapsing distinct assets onto one id ([#101](https://github.com/luiacuaniello/perspectivegraph/issues/101)) ([c9aeee5](https://github.com/luiacuaniello/perspectivegraph/commit/c9aeee5ddfccb83eccee3011060d7c2674b1e744))

## [0.9.3](https://github.com/luiacuaniello/perspectivegraph/compare/v0.9.2...v0.9.3) (2026-08-03)


### Bug Fixes

* **analyzer:** shorten node ids on rune and word boundaries, and say the detections are alternatives ([#99](https://github.com/luiacuaniello/perspectivegraph/issues/99)) ([1bf2bc3](https://github.com/luiacuaniello/perspectivegraph/commit/1bf2bc32a88b4e1636ab1fe8cf4b37b8afed4f2f))

## [0.9.2](https://github.com/luiacuaniello/perspectivegraph/compare/v0.9.1...v0.9.2) (2026-08-03)


### Bug Fixes

* **dashboard:** resolve the react-hooks warnings, and keep the one that is deliberate ([#91](https://github.com/luiacuaniello/perspectivegraph/issues/91)) ([d631348](https://github.com/luiacuaniello/perspectivegraph/commit/d631348f0ff532b17511bf847e870eccdca9d5c8))

## [0.9.1](https://github.com/luiacuaniello/perspectivegraph/compare/v0.9.0...v0.9.1) (2026-08-03)


### Bug Fixes

* **fuzz:** stop reading a clean -fuzztime expiry as a finding ([#82](https://github.com/luiacuaniello/perspectivegraph/issues/82)) ([dd4e2a4](https://github.com/luiacuaniello/perspectivegraph/commit/dd4e2a45b767d64013b63ad06c4547e324da2cd6))
* **release:** sign the checksums with a bundle, and verify it where it is made ([#88](https://github.com/luiacuaniello/perspectivegraph/issues/88)) ([33e7b08](https://github.com/luiacuaniello/perspectivegraph/commit/33e7b08ecc808bee37765bc7a90acf4020803595))

## [0.9.0](https://github.com/luiacuaniello/perspectivegraph/compare/v0.8.0...v0.9.0) (2026-07-31)


### Features

* **calibration:** grade the engine on forecasts it made before the a… ([#79](https://github.com/luiacuaniello/perspectivegraph/issues/79)) ([2a6f872](https://github.com/luiacuaniello/perspectivegraph/commit/2a6f87213e35d2dff7ad0149bf74f4dd9be794aa))

## [0.8.0](https://github.com/luiacuaniello/perspectivegraph/compare/v0.7.0...v0.8.0) (2026-07-31)


### Features

* **dashboard:** rank by the number that actually ranks, and refresh the frontend deps ([#76](https://github.com/luiacuaniello/perspectivegraph/issues/76)) ([f5dd296](https://github.com/luiacuaniello/perspectivegraph/commit/f5dd296c29bd8ac7d78cc86621990d13a691d3e5))


### Bug Fixes

* **ci:** build each image stage natively, so a release cannot hang on QEMU ([#72](https://github.com/luiacuaniello/perspectivegraph/issues/72)) ([322e46e](https://github.com/luiacuaniello/perspectivegraph/commit/322e46ee76f8fd043ecd5713bf1e30ea9c145859))
* **ci:** build the tag a release names, not the branch it was dispatched from ([#74](https://github.com/luiacuaniello/perspectivegraph/issues/74)) ([d086962](https://github.com/luiacuaniello/perspectivegraph/commit/d0869625c54790e2e19f43e8bfd6cb4356f3abec))
* **ci:** move `latest` only when the tag being built is the newest release ([#75](https://github.com/luiacuaniello/perspectivegraph/issues/75)) ([3c9813a](https://github.com/luiacuaniello/perspectivegraph/commit/3c9813a2866dfc5f10323b63c2f84cf8cb7fcba9))

## [0.7.0](https://github.com/luiacuaniello/perspectivegraph/compare/v0.6.0...v0.7.0) (2026-07-29)


### Features

* **ai:** contain hostile environment strings in the prompt, and prove it ([#68](https://github.com/luiacuaniello/perspectivegraph/issues/68)) ([a18d86b](https://github.com/luiacuaniello/perspectivegraph/commit/a18d86bca8361a7fd432b794b1c8d55d43a17ed3))
* **release:** publish signed CLI binaries, so the 30-second path exists ([#71](https://github.com/luiacuaniello/perspectivegraph/issues/71)) ([0c9d448](https://github.com/luiacuaniello/perspectivegraph/commit/0c9d44847861b985104ef1c4d450a67ba3e293ed))


### Bug Fixes

* **ingest:** record that a crown jewel came from a tag, so ranking can see it ([#70](https://github.com/luiacuaniello/perspectivegraph/issues/70)) ([f72b5ab](https://github.com/luiacuaniello/perspectivegraph/commit/f72b5ab4bd281b1ca99bc6db17f6b3bccaee6bfa))

## [0.6.0](https://github.com/luiacuaniello/perspectivegraph/compare/v0.5.0...v0.6.0) (2026-07-27)


### Features

* **ai:** every answer names the model that wrote it ([#65](https://github.com/luiacuaniello/perspectivegraph/issues/65)) ([70967ac](https://github.com/luiacuaniello/perspectivegraph/commit/70967aca6a88ffb2afe53d4cd2a1baa7ebd6db0e))


### Bug Fixes

* **ai:** tell the model the scores are estimates, and pin the current Opus ([#63](https://github.com/luiacuaniello/perspectivegraph/issues/63)) ([243fd92](https://github.com/luiacuaniello/perspectivegraph/commit/243fd9202b0bd46999eb11a96fc5c32d8ebe9bf8))

## [0.5.0](https://github.com/luiacuaniello/perspectivegraph/compare/v0.4.0...v0.5.0) (2026-07-26)


### Features

* **mcp:** declare the read-only surface on the wire, and contain tool panics ([#62](https://github.com/luiacuaniello/perspectivegraph/issues/62)) ([39ba517](https://github.com/luiacuaniello/perspectivegraph/commit/39ba5174e795e3b6eca53c0fe8e47387b4883338))


### Bug Fixes

* **build:** install the frontend from the lockfile, reproducibly ([#55](https://github.com/luiacuaniello/perspectivegraph/issues/55)) ([bd73533](https://github.com/luiacuaniello/perspectivegraph/commit/bd73533c3b56933b77068717d5ae50e3f750e8fd))
* **redteam:** a denial with no resource named refutes only the account-wide claim ([#61](https://github.com/luiacuaniello/perspectivegraph/issues/61)) ([f86aff3](https://github.com/luiacuaniello/perspectivegraph/commit/f86aff3bd5b63095d893d8ffd7bf41c443e03dab))
* **redteam:** stop reading an unevaluated Condition as a refusal ([#60](https://github.com/luiacuaniello/perspectivegraph/issues/60)) ([061fce2](https://github.com/luiacuaniello/perspectivegraph/commit/061fce214d690c0e6d8527caef69d2de3c552590))

## [0.4.0](https://github.com/luiacuaniello/perspectivegraph/compare/v0.3.0...v0.4.0) (2026-07-26)


### Features

* API stability policy with a frozen, drift-guarded GraphQL schema ([7d2255b](https://github.com/luiacuaniello/perspectivegraph/commit/7d2255be1f453c80018bc19f9b9b7970f01913b0))
* CloudGoat attack-path calibration harness for real AWS ([136b40f](https://github.com/luiacuaniello/perspectivegraph/commit/136b40fe1b3e5887d6e3ad032e371a8eb01449ec))
* CodeQL analysis and fuzzing of the ingest parse boundary ([9cb3b50](https://github.com/luiacuaniello/perspectivegraph/commit/9cb3b50e2d0c11801f121fde3fb188c5995aa78e))
* **dashboard:** restructure around the decision, not the engine's modules ([5c02813](https://github.com/luiacuaniello/perspectivegraph/commit/5c028139013857b7663ac3250a48220371ac7b78))
* **iam:** grade escalation claims against AWS and honour boundaries ([64d4909](https://github.com/luiacuaniello/perspectivegraph/commit/64d4909a17510f4f39991ff1be1a81d5daf35cdc))
* **iam:** honor explicit Deny and resource scoping in privesc detection ([a0c1c33](https://github.com/luiacuaniello/perspectivegraph/commit/a0c1c33f3d39cc0c44893a1da866aa46da4b68c9))
* link EC2 instances to their instance-profile role (the IMDS hop) ([f30ee16](https://github.com/luiacuaniello/perspectivegraph/commit/f30ee1676c72b7e862a93b7dacea06345fe49914))
* **mcp:** serve the engine as tools an AI agent can call ([499b42c](https://github.com/luiacuaniello/perspectivegraph/commit/499b42cb939a948e920c06277a83e1a83c92c78a))
* observability dashboard + alerts and a scale-test harness ([cda5cd9](https://github.com/luiacuaniello/perspectivegraph/commit/cda5cd9a806f9393dec5e6102cabe992881b5047))
* **redteam:** AWS-oracle harness that generates independent calibration verdicts ([7b5c5df](https://github.com/luiacuaniello/perspectivegraph/commit/7b5c5df1b5db7bf306d773f7186026c5de7b82c1))
* secure-by-default production deployment profile ([9b4b1ac](https://github.com/luiacuaniello/perspectivegraph/commit/9b4b1acdb28d1a3fc3085f974e86f1b8dae9adbe))
* **security:** refuse to start unauthenticated when PG_ENV=production ([60ebcfa](https://github.com/luiacuaniello/perspectivegraph/commit/60ebcfa2b01ea4c6ec37a260b1ea241140a1ca26))


### Bug Fixes

* **ci:** stop piping an unpinned install script into sh, drop ambient token permissions ([9d138b5](https://github.com/luiacuaniello/perspectivegraph/commit/9d138b5f50662e831e6e5bcd1722ac5a3f26d568))
* **dashboard:** stop polling two unbounded collections and one full simulation ([18c31c4](https://github.com/luiacuaniello/perspectivegraph/commit/18c31c42f0ba222b700df4742b7af2acb0515eb9))
* **deps:** bump brace-expansion to 5.0.8 (GHSA-mh99-v99m-4gvg) ([e28ca15](https://github.com/luiacuaniello/perspectivegraph/commit/e28ca1534127cb6ee498b0f23a224225d847a030))
* **docs:** keep the cosign example runnable next to the version annotation ([#54](https://github.com/luiacuaniello/perspectivegraph/issues/54)) ([9935e39](https://github.com/luiacuaniello/perspectivegraph/commit/9935e39851faa1eab9a57f604520d33ad016b3ac))
* harden the AWS harness against real-scenario quirks ([0e05e98](https://github.com/luiacuaniello/perspectivegraph/commit/0e05e98dc405ff0b2284d12b9ec9382b37780b98))
* **release:** build images for arm64 too, and tell people they exist ([1a71212](https://github.com/luiacuaniello/perspectivegraph/commit/1a71212368d3ff2dd7beef76ed70e8ceb57d020e))
* **sast:** suppress gosec G101 false positive on credential_exposed label ([a53229b](https://github.com/luiacuaniello/perspectivegraph/commit/a53229b679eb59af4b12cba53ddc2885f34f3501))
* **ui:** close the explainer by default, honour browser back, disclose how this is built ([293e98c](https://github.com/luiacuaniello/perspectivegraph/commit/293e98c6a2c8e6aa4033ddf0bd5d2b610f976ed2))

## [0.3.0](https://github.com/luiacuaniello/perspectivegraph/compare/v0.2.0...v0.3.0) (2026-07-11)


### Features

* agentless connectors, triage, SSO login, PR gate, AI, and scale ([80b2b11](https://github.com/luiacuaniello/perspectivegraph/commit/80b2b11503cb0702a10422d4db61bba67ebbe9d1))
* Azure connector, math calibration, UX restyle, doc/screenshot refresh ([394a9f7](https://github.com/luiacuaniello/perspectivegraph/commit/394a9f7cd6440dd1d8bfc22d14e13b86935f68ee))
* initial release of PerspectiveGraph ([a1a901a](https://github.com/luiacuaniello/perspectivegraph/commit/a1a901a79b8a395e4f873ff15cffdfe61655f960))
* real-data validation + cloud network reachability precision ([d1ec584](https://github.com/luiacuaniello/perspectivegraph/commit/d1ec584177a0772d15ba7d1417d8ca3d4d2e1a44))
* sensitive-asset terminology, Azure fix, logo + UX polish, docs into README ([444a5e8](https://github.com/luiacuaniello/perspectivegraph/commit/444a5e86c2726305f2da3ed43872fb771c25b219))


### Bug Fixes

* bump Go toolchain to 1.25.12 to clear two stdlib CVEs ([c628cc1](https://github.com/luiacuaniello/perspectivegraph/commit/c628cc12507d6d8af6521c87b2e6573f2c6954c9))

## [Unreleased]

The "demo → production" line of work: make the attack-path **score honest about its
own uncertainty**, then **validate it against reality** and let that evidence decide
what to build next.

### Added
- **Probability calibration** - every red-team/BAS verdict captures the path's
  predicted score (server-side), turning the verdict log into a calibration dataset.
  The engine grades its own forecasts: Brier, log loss, ECE and a reliability diagram,
  with an honest verdict and an advisory rescale. GraphQL `calibration`; a Calibration
  panel on the Overview. The line between a demo and a risk tool you can put in front
  of an auditor.
- **Calibration diagnostics** - turns "are we calibrated?" into "and therefore what
  should we build?": a **cross-validated** isotonic recalibration (+ a map consumers
  apply out-of-band), calibration **segmented** by path structure (correlated/long ⇒
  structural), a **detection axis** (operator marks a confirmed verdict `detected`),
  and the Murphy resolution term - folded into one `diagnosis`
  (`recalibrate-first | structural (#6) | detection-axis (#7) | low-resolution`).
- **Calibration self-test** - `genverdicts` subcommand + `make calibration-selftest
  SCENARIO=…` draw verdicts from a *known* reality so the diagnostics can be validated
  without real vulnerable infra; the same scenarios run as a deterministic in-process
  CI test (`TestCalibrationScenarioDiagnosesEndToEnd`).
- **Epistemic uncertainty** - each edge is a Beta posterior whose width reflects its
  evidence (KEV/runtime tight, heuristic wide), propagated to a per-path 90% credible
  interval (`scoreCiLow`/`scoreCiHigh`) and a Beta-resampled headline risk band
  (replacing the flat ±30% sensitivity wiggle). Dependency-free Marsaglia-Tsang sampler.
- **Attacker-profile mixture** - the score is also marginalized over a latent attacker
  capability, `S(P) = Σ P(c)·∏ p(e|c)` (commodity/criminal/apt), reintroducing the
  positive correlation the bare product drops. Per-profile breakdown `mixtureScore` /
  `profileScores`; threat-model priors via `ATTACKER_PROFILE_PRIORS`.
- **Calibration trend** - Brier/ECE/sample-count over time (`calibrationTrend`, sampled
  each analyzer pass, persisted), shown as a "Brier over time" sparkline so a
  calibration program can watch the evidence accumulate.
- **Azure agentless connector** (`azure`) - a second cloud PULL source alongside `aws`,
  broadening the "connect read-only, see attack paths in minutes" reach. Azure's native
  model differs from the collector shape, so a thin mapper turns normalized `az` state
  into the `cloudnet` shape (NSG inbound Allow rules → security groups: CIDR sources →
  IpRanges with the `Internet` service tag normalizing to `0.0.0.0/0` so exposure is
  detected, and **ASG** sources → SG-to-SG `UserIdGroupPairs`, Azure's east-west
  micro-segmentation; VMs → instances bound to their NSGs **and ASGs** + tags; VNet
  peerings → VPC peerings), then the **same** `cloudnet` collector parses it - identity
  resolution, graph and analyzer run unchanged. The ASG mapping is what lets the exposed
  tier actually reach the crown jewel (without it the web VM dead-ends). Transport is
  `fixtures` today (normalized `az network`/`az vm -o json`, no credentials), with
  `azure-sdk-for-go` the wired extension point. `CONNECTORS_ENABLED=aws,azure`,
  `AZURE_CONNECTOR_MODE`/`AZURE_FIXTURES_DIR`, wired through compose + Helm; covered by a
  fixtures test (Internet-open NSG → internet-exposed web VM → ASG east-west → crown-jewel
  DB, the full internet → jewel path).

### Changed
- **Cloud network reachability precision: route tables + NACLs.** An open security
  group is necessary but not sufficient to reach an instance - it also needs a route
  to an internet gateway and a permitting network ACL. The `cloudnet` collector now
  accepts optional `subnets` / `route_tables` / `network_acls` (real `describe-subnets`
  / `describe-route-tables` / `describe-network-acls` shapes): an SG-open instance is
  flagged `internet_exposed` only if its subnet has a `0.0.0.0/0` → `igw-*` route AND
  its NACL admits internet ingress (evaluated in ascending rule order, first
  `0.0.0.0/0` match wins). This removes the classic false positive - an open SG on an
  instance in a *private* subnet (routed only through a NAT) - which is exactly the
  reachability-precision frontier where trust is won or lost. Backward-compatible: with
  no subnet/route/NACL data the SG-only heuristic stands, so existing feeds are
  unchanged; a blocked instance carries a `net_reachability` note explaining why. The
  live AWS connector (`sdk` mode) now fetches it too - `DescribeRouteTables` /
  `DescribeNetworkAcls` / `DescribeSubnets`, resolving each subnet to its route table
  (explicit association or the VPC's main) and NACL - so the agentless PULL produces the
  enriched bundle directly (grant adds `ec2:DescribeRouteTables`/`DescribeNetworkAcls`/
  `DescribeSubnets`, all in SecurityAudit/ViewOnlyAccess). Hardened for real VPCs before
  first contact: the default route's target is classified (NAT / transit-gateway / VPC
  peering / egress-only-IGW are all private egress, only `igw-*` is internet), IPv6
  (`::/0`) public subnets are handled, and terminated/shutting-down instances are dropped
  instead of emitting phantom seeds; the `net_reachability` note now names the egress
  path. Covered by fake-client + collector tests.
- **k8s escalation scoring gains resolution (a calibration-driven fix).** The
  `CAN_ESCALATE_TO` edge was a flat `0.9` for every RBAC primitive, so the path score
  couldn't tell a genuinely-exploitable escalation from a false positive. A
  real-topology calibration run (a `kind` cluster with misconfigured RBAC, exploited
  live, verdict taken from the API server's own RBAC decision) diagnosed exactly this
  as `low-resolution`. `escalationProb` now weights each primitive by how reliably it
  actually reaches cluster-admin: `bind` on rolebindings drops to `0.4` (Kubernetes'
  own anti-privilege-escalation usually refuses it - the common false positive), while
  `escalate`/`impersonate`/`secrets/read`/`serviceaccounts/token` stay high (0.85-0.9)
  and `workloads/create` sits at `0.6`. The score now discriminates (a secrets/read
  path at ~0.49 vs a bind path at ~0.23), and re-calibration moves the diagnosis off
  `low-resolution` to the fixable `recalibrate-first` - the calibration flywheel closing
  on the model's own behavior. Added the repeatable harnesses that surface this
  (`make validate-harness` / `make validate-harness-k8s`) and default-on verdict
  persistence in `docker compose` (a `perspective-govdata` volume + a `gov-init`
  ownership fix so the non-root backend can write it).
- **Real-account validation for the live AWS connector.** A new `awscollect`
  subcommand (and `make validate-aws`) runs the `sdk` connector once against a real
  read-only account (`describe-*` only, no writes) and prints what it discovered - the
  internet-exposed seeds vs the SG-open instances the route/NACL layer suppressed, each
  naming why. It's the first-contact check for reachability precision on data you didn't
  design; `-json` dumps the raw events and `-ingest <url>` pushes them into a running
  stack for full path scoring. Read-only grant: SecurityAudit / ViewOnlyAccess.
- **Terminology + UX polish.** The user-facing vocabulary drops "crown jewel" for the
  plainer, more neutral **sensitive asset** across the whole product surface - the
  dashboard (labels, tooltips, legends, hero and per-path copy), the triage priority
  factors (`sensitive asset target`), the policy invariant (`no-internet-to-sensitive-asset`
  + description), the OSCAL export, the GitHub PR comment / merge-gate status, and the
  product docs (README, ARCHITECTURE, GUIDA, DEMO, ONBOARDING). The gem glyph stays as
  the marker. The graph property key (`crown_jewel`), the operator
  tag (`crown-jewel: true`) and the API field names are unchanged (data contract). Two
  small simplifications rode along: the policy-violations view dropped a paragraph that
  duplicated its own subtitle, and the attack-path header no longer shows a
  "runtime-confirmed" priority chip next to the identical "ACTIVELY EXPLOITED" status
  badge.
- **Dashboard restyle - minimal over decorative.** The overview went from nine co-equal
  rainbow stat cards to a single hero metric (account compromise, with the calibration
  verdict beside it and a plain-language read) over a compact secondary strip. Surfaces
  are now flat (dropped the glass blur, the tactical grid mesh, the accent glows, and the
  neon text glow), colour is monochrome with one indigo accent and semantic red/amber
  reserved for real risk, and every label is sentence case. The primitives changed once
  (`index.css`, `tailwind.config.js`) so the whole app - sidebar, buttons, path list and
  detail, remediation, legend - flattened together. Dark stays the default; light is
  refined to match. Per-view simplifications followed: policy violations group by rule
  (the description shown once with an instance count, not repeated per offending subgraph),
  and the attack-path detail folds the score's four separate readouts into one coherent
  line (score + 90% credible interval + confidence, with the correlation ceiling as a
  subtle note) and drops the node chain the kill chain already shows.
- The path score `∏p` is now framed as the **baseline**, with three honest uncertainty
  views layered on (correlation band `[score, scoreUpperBound]`, the credible interval,
  and the attacker-profile mixture); the README "core idea" reflects this.
- `brierRecalibrated` is **k-fold cross-validated** (out-of-sample, so it doesn't
  overfit on thin real data); the calibration report carries `persistent` and the
  dashboard flags an `in-memory` verdict store (`VALIDATIONS_PATH` to persist).
- Documented the **EPSS input-provenance caveat** (a marginal exploitation rate, not a
  conditional per-edge traversal probability) at the source - fed as-is on purpose so
  calibration reveals/corrects the bias rather than a silent transform.

- **EPSS conditional-traversal map (P4, opt-in)** - EPSS is a *marginal* 30-day
  exploitation-in-the-wild rate, not the conditional a positioned attacker's traversal
  needs (`P(traverse this edge | already on the path)`), so feeding it as `p(e)` tends to
  understate a present attacker. `threatintel.EdgeProbability` now routes EPSS through an
  explicit `TraversalFromEPSS(epss) = epss^gamma` hook: `gamma < 1` lifts the marginal
  toward the conditional, `gamma = 1` (default) keeps EPSS as-is - the honest baseline the
  calibration loop still grades. Configurable via `EPSS_TRAVERSAL_GAMMA` (config ->
  compose -> Helm). It is a documented *prior*, not a fitted map: fitting `p(traverse|EPSS)`
  needs per-edge verdict ground truth (path-level verdicts don't isolate one edge), so the
  engine never rewrites the input silently - the operator opts in. The KEV branch (observed
  exploitation) is left untouched.
- **Common-cause correlation in the risk Monte Carlo (P3)** - the headline compromise
  probability sampled every edge independently, so two attack routes that both rest on
  the *same* weakness (one CVE, one leaked credential) counted as real redundancy and
  overstated reachability. Edges can now carry a `weight_cause` (the shared CVE/credential
  id); the Monte Carlo couples same-cause edges comonotonically - one draw per cause per
  trial - so a shared weakness's failure knocks out all its routes together (P(all) = min
  p, the Fréchet coupling). Applied consistently across the point, credible-band, and
  attacker-mixture reachability passes; deterministic (reproducible seed) and a no-op for
  edges without a cause. Collectors stamping `weight_cause` is the remaining data task; the
  model is ready. (For a single path the Fréchet ceiling `scoreUpperBound = min p` already
  captured this; P3 adds it to the multi-route aggregate.)
- **One coherent score posterior (P2)** - the per-path uncertainty was four numbers
  describing different quantities: the point `score` (independent `∏p`), a `scoreUpperBound`
  (Fréchet correlation ceiling), a credible interval computed on the *independent product*,
  and a separate attacker-`mixtureScore`. They didn't nest. P2 replaces the interval with a
  single Monte Carlo that composes epistemic uncertainty (each hop a Beta posterior) with
  the attacker-capability mixture in one pass, exposing `posteriorMean` (the coherent point
  estimate the interval now brackets, correcting the Jensen gap the plug-in mixture ignores)
  with `[scoreCiLow, scoreCiHigh]` around it. Beta concentration is now evidence-count-derived
  when an edge carries an `evidence_count` (`κ = count + prior`), falling back to the
  basis-confidence heuristic otherwise. Deterministic (seeded per path id), so parallel
  pathfinding stays byte-identical.
- **Per-basis recalibration (P1)** - the global isotonic map is monotone in the raw
  score, so it can't fix a bias *structured by evidence provenance*: if EPSS-derived
  hops run hot and heuristic hops run cold at the same score, no single curve corrects
  both, and they can even cancel at the aggregate so the global report reads
  "well-calibrated" while the model is badly miscalibrated per class. The engine now
  buckets each verdict by the path's weakest-evidence basis and fits a per-basis Platt
  correction (ridge-shrunk toward identity so thin buckets stay near the raw score),
  cross-validated. `brierRecalibratedByBasis` vs the global `brierRecalibrated`
  quantifies how much the miscalibration is provenance-structured; `basisSegments`
  shows which basis is off; `recalibrationByBasis` is the per-basis map to apply; and
  the `diagnosis` recommends per-basis recalibration when it materially wins. A
  `per-basis` self-test scenario (`make calibration-selftest SCENARIO=per-basis`) and a
  CI test guard the machinery.
- **Automatic BAS verdict import** - `POST /validations/import` is the push path a
  red-team/BAS platform's post-run webhook calls: it takes a whole report (a source +
  many findings), matches each finding to a live path server-side (by engine path id,
  or by crown-jewel target + optional entry name), captures the prediction, records it,
  and returns `{recorded, unmatched}` - no per-finding round-trips, no client-side
  matching. Findings carry `scope` (path|target) so they feed the right calibration
  track; the `importverdicts` CLI still works for file-based imports.

### Fixed
- **Helm persistence was silently broken.** `persistence.enabled: true` mounted an RWO
  PVC at `/data` and pointed the governance stores (validations/history/suppressions/
  tickets/audit) at it, but with no pod `fsGroup` the volume stayed root-owned and the
  nonroot (65532) distroless backend could not write - the first verdict failed. Added a
  pod `securityContext` (`fsGroup`/`runAsNonRoot`/`runAsUser` 65532) so the PVC is
  writable, a container `securityContext` (drop ALL caps, no privilege escalation,
  read-only rootfs) matching the compose hardening, and a `/tmp` emptyDir for the
  read-only rootfs. This makes the durable validation store - the calibration dataset
  the whole demo→production story rests on - actually persist.
- **Calibration graded the wrong event.** A single track paired every verdict's
  outcome with the path score `S(P)`, but a "the crown jewel was reached" verdict is
  an *any-route* event, not "this exact path was traversable" - conflating them biased
  the report. Verdicts now carry a `scope`: **path**-scoped grade `S(P)` (this path),
  **target**-scoped grade the per-target Monte Carlo compromise probability (the jewel
  reached at all), captured server-side. They run as two independent tracks
  (`calibration` and the nested `calibration.target`). `POST /validations` and
  `importverdicts` accept `scope: path|target` (default `path`, back-compatible); a
  path may carry one verdict of each scope.
- **K8s RBAC Group/User subjects** - a `(Cluster)RoleBinding` whose subject was a
  `Group` or `User` (not a `ServiceAccount`) drew no edge, so binding a group to a
  powerful role - e.g. `system:serviceaccounts:<ns>` or `system:authenticated` to
  cluster-admin, a common real-world misconfig - was invisible (a real `missed`
  verdict, precision/recall's false-negative, surfaced it on a live cluster). The
  collector now expands serviceaccount groups to the pods they cover, binds
  `system:unauthenticated`/`system:anonymous` to an internet-exposed anonymous
  principal, and records named/OIDC groups/users as standalone principals.
- **`make ingest-k8s` now fetches namespaced `role`** (not just `clusterrole`) so a
  namespaced escalation Role is visible to the collector (which already handled it).
- **Container-escape via added Linux capabilities** - `escapeReason` read only
  `privileged`/`hostPID`/`hostNetwork`/`hostIPC`/`hostPath`, so a non-privileged pod
  that adds a host-breaking capability (`SYS_ADMIN` and friends, or `ALL`) drew no
  escape edge and its *internet → pod → host* path was invisible. The collector now
  inspects `securityContext.capabilities.add` (CAP_ prefix / casing normalized) and
  emits `ESCAPES_TO` cluster-admin for the privileged-equivalent set.

### Security
- **Go toolchain 1.25.11 → 1.25.12** to clear two standard-library CVEs that the CI
  govulncheck + Trivy gates flagged: `GO-2026-5856` (Encrypted Client Hello privacy
  leak in `crypto/tls`, reachable via the NATS TLS handshake, HTTPS server and HTTP
  client) and `CVE-2026-39822` (HIGH - `os.Root` symlink-following directory traversal).
  Both are fixed in go1.25.12; no application-code change. Pinned consistently across
  `go.mod` (`toolchain`), CI (`go-version`), the backend Dockerfile (digest-pinned
  `golang:1.25.12-alpine`), the dev/harness scripts and CONTRIBUTING. Verified locally:
  govulncheck now reports 0 affected vulnerabilities.
- **Release-readiness hardening for going public.** Added `CODEOWNERS` and a `NOTICE`
  file; pinned every GitHub Actions dependency to a commit SHA (Dependabot's
  `github-actions` updates keep them current); added an OpenSSF Scorecard workflow; and
  a candid "Project status & maturity" section to the README that scopes exactly what is
  feature-complete, what is only calibrated on synthetic topology, and what still needs
  operator hardening before production. Published a [threat model](docs/THREAT-MODEL.md)
  (trust boundaries, assets, STRIDE walk with residual risk, and an operator checklist),
  linked from the README and SECURITY.md.
- **Signed, SBOM'd, provenanced release images.** A `publish-images` workflow (called
  by release-please when a release is cut, so it fires without a PAT) builds and pushes
  both images to GHCR, **signs them with cosign keyless** (Sigstore/OIDC, no long-lived
  keys), generates an **SPDX SBOM** per image (attested to the image and attached to the
  GitHub release), and attaches a **SLSA build-provenance** attestation. SECURITY.md now
  documents how to verify all three before running an image.
- **Operations & production-hardening runbook** ([docs/OPERATIONS.md](docs/OPERATIONS.md)) -
  what changes from the demo defaults for a real deployment: the secure-config env
  reference (auth, ingest HMAC + rate limit, TLS, `POSTGRES_SSLMODE`), external managed
  Postgres+AGE, **backup & restore** of the graph, upgrades, observability/SLOs, HA notes,
  and a pre-production checklist. Linked from the README maturity section.

## [0.2.0] - 2026-06-23

### Added
- **Agentless connectors** - a PULL ingestion framework plus an AWS connector
  (bundled fixtures and a live `aws-sdk-go-v2` EC2/IAM path via AssumeRole),
  leader-gated with a per-collect timeout (`CONNECTORS_ENABLED`, `AWS_*`).
- **Triage priority** - a composite per-path priority `[0,100]` (P1/P2/P3) with
  explainable factors; paths are returned priority-first so `attackPaths(limit:N)`
  is the actionable Top-N.
- **SSO login** - public `GET /auth/config` and a dashboard login gate running the
  full OIDC Authorization-Code + PKCE flow (RFC 7636) with a token fallback;
  per-tenant isolation proven by an end-to-end test. A bundled Keycloak demo
  (`docker compose --profile sso`, user `demo/demo`) exercises it locally.
- **Dev workflow** - a GitHub PR merge-gate commit status (red on an
  internet→crown-jewel path) and `POST /remediation/pr` that opens a branch +
  commit + pull request with the generated fix.
- **AI-native layer** - natural-language query, executive summary, and path
  explanation, grounded in the live attack paths; backed by Claude **or**
  HuggingFace / any OpenAI-compatible endpoint, self-gated and fully audited.
- **Scale** - parallel per-seed pathfinding (`ANALYZER_WORKERS`, byte-identical
  output), opt-in incremental snapshotting (`ANALYZER_INCREMENTAL`), benchmarks
  (`make bench`), and a `genload` load generator.
- Deployment: every feature env var wired through `docker-compose.yml` and the
  Helm chart; at-rest encryption, signed exports, and abuse detection surfaced
  as first-class config.

### Changed
- Dashboard image hardening: distroless backend stays at 0 CVEs; the dashboard
  drops `curl` + its dependency chain and bumps the nginx base, reaching 0
  critical / 0 high.

### Fixed
- Dashboard nginx now proxies `/auth/config`, `/ai/`, and `/remediation/` to the
  backend, so the login gate, AI assistant, and open-fix-PR work same-origin in
  the container (previously only reachable on `:8080` directly).
- JWKS cache refetches on an unknown `kid` (rate-limited), so an IdP key rotation
  is picked up promptly instead of rejecting valid tokens until the TTL lapses.
- The brute-force lockout now counts only a *rejected credential*, not anonymous
  requests or a valid token with an insufficient role - so a login-gated SPA
  polling before sign-in can no longer trip the lockout on itself.

## [0.1.0] - 2026-06-22

### Added
- Initial release of PerspectiveGraph: the DevSecOps attack-path correlation
  engine - graph core (Apache AGE), ingestion + normalization, the analyzer
  (critical paths, risk, policy invariants, temporal history), GraphQL API +
  React dashboard, exports, and the security/governance baseline.

[Unreleased]: https://github.com/luiacuaniello/perspectivegraph/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/luiacuaniello/perspectivegraph/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/luiacuaniello/perspectivegraph/releases/tag/v0.1.0
