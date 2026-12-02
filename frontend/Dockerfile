# syntax=docker/dockerfile:1
# Build the dashboard and serve the static assets with nginx. A default nginx
# config (SPA routing + /graphql proxy to the backend) is baked in so the image
# runs standalone under docker compose; in Kubernetes the Helm chart mounts its
# own config over it.

# --platform=$BUILDPLATFORM pins this stage to the RUNNER's architecture, not the
# target's. The output of `npm run build` is JavaScript, CSS and HTML - it has no
# architecture - so emulating the whole Node toolchain under QEMU to produce arm64
# assets buys nothing and costs hours: vite/rolldown are native Rust binaries, and
# emulated they crawl. Only the nginx stage below varies per target.
#
# This line is the only place Node is named. CI's setup-node and `make lockfile` read it
# through scripts/node-image.sh, so the bump Dependabot proposes here is complete. The tag
# is the exact version, not `24-alpine`: a floating tag moves the Node version under an
# unchanged-looking line, and nothing reading it could say which Node it is.
FROM --platform=$BUILDPLATFORM node:24.22.3-alpine@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5 AS build
WORKDIR /app
COPY package*.json ./
# `npm ci`, never `npm install`: it installs exactly what package-lock.json pins and
# fails rather than resolving anything new, so this image is reproducible and the SBOM
# and SLSA provenance attached to it describe what is actually inside. `npm install`
# would quietly resolve unpinned transitives at build time, which is not a supply chain
# a consumer can verify.
#
# The lockfile must therefore be complete for linux/amd64 and linux/arm64. npm only
# records the transitive dependencies of optional platform packages for the platform it
# runs on, so a lockfile regenerated on macOS drops entries this build needs and `npm
# ci` fails here loudly. Regenerate it with `make lockfile`, which runs npm in this same
# image rather than on the developer's machine.
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

FROM nginx:1.31.10-alpine-slim@sha256:c293b28729906d97fa5302fce3bd79bd27a3ea9a5d9604e21c6ff0ebf14549fc
# Base is pinned by digest for reproducibility; apk upgrade patches any OS-package
# CVEs disclosed since that digest was built (e.g. openssl/libxml2), so the image
# stays current without waiting on a base rebuild. Keeps the Trivy CI gate green.
#
# The -slim variant, because this is a static-file server (nginx serves the built SPA,
# and the healthcheck uses busybox's wget): no config here or in the Helm chart loads a
# module. The full -alpine image adds five of them (acme, geoip, image-filter, njs, xslt)
# and everything they pull in - 71 packages against 21, curl among them - and every one
# is a CVE that can fail this image's scan without being code it runs: libexpat and
# libX11, both High against 1.38.1, came in through libgd, which only image-filter needs.
RUN apk upgrade --no-cache
COPY --from=build /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 80
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
    CMD ["wget", "-q", "-O", "-", "http://127.0.0.1/"]
