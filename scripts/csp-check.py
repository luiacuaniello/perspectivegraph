#!/usr/bin/env python3
"""Assert the Content-Security-Policy stays true to what the page actually needs.

Four things rot silently and only show up as a broken dashboard in production:

  1. The CSP pins a sha256 of the inline <script> in index.html - the theme applied
     before first paint. Edit that script by a byte and the browser refuses to run it:
     the page loads unstyled, or flashes light before going dark, and nothing in the
     build says why. So the hash is recomputed here from index.html and compared.

  2. Two nginx configs serve the same SPA - the one baked into the image and the one the
     Helm chart mounts over it. The chart's used to carry no security headers at all
     while the image's did. Divergence means the header set you tested in `docker
     compose` is not the one Kubernetes serves. So the policies are compared, as served:
     the image's after frontend/sign-in-csp.sh, the chart's as helm renders it.

  3. /graphql serves the API's own GraphiQL page, under a policy of its own that lets it
     run its pinned files alone. The dashboard's policy, added there as well, is enforced
     beside it and refuses those files: the playground stays at "Loading GraphiQL...".
     So that location must set headers of its own - nginx then adds none of the
     server-level set - and no Content-Security-Policy, while keeping nosniff and DENY.

  4. An SSO sign-in ends with a request from the page to the identity provider's token
     endpoint. A policy that does not name it stops every sign-in there, which is what
     happened from 1.5.1 to 1.44.1. So with that address configured both policies must
     name it and nothing more, and refuse to serve one that could rewrite the policy. A
     config that somebody mounted over the image's is theirs, and is left alone.

Run: python3 scripts/csp-check.py   (needs helm, sh and sed)
"""

import base64
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
INDEX = ROOT / "frontend" / "index.html"

TOKEN_URL = "https://idp.example:8443/realms/a_b/protocol/openid-connect/token"
# What connect-src adds to 'self' for each address that may be configured: nothing for a
# provider behind the dashboard's own host, given as a path.
ALLOWED = {
    "": "",
    TOKEN_URL: " " + TOKEN_URL,
    TOKEN_URL + "?p=policy": " " + TOKEN_URL,
    "/realms/a_b/protocol/openid-connect/token": "",
}
NOT_NAMEABLE = [
    "https://idp.example/token; script-src *",
    "https://idp.example/token script-src",
    'https://idp.example/token"',
    "https://idp.example/$host",
    "https://idp.example/token\nadd_header X y;",
    "https://idp.example/token,https://elsewhere.example",
    "https://*.example/token",
    "https://user@idp.example/token",
    "https://[::1]:8443/token",
    "idp.example/token",
    "//idp.example/token",
    "javascript:alert(1)",
]
NGINX_CONF = (ROOT / "frontend" / "nginx.conf").read_text(encoding="utf-8")


def start(conf: pathlib.Path, token_url: str) -> str:
    """Do to that config what the start of a dashboard container does, and return its words."""
    return subprocess.run(
        ["sh", str(ROOT / "frontend" / "sign-in-csp.sh"), str(conf)],
        env={**os.environ, "OIDC_TOKEN_URL": token_url}, check=True, capture_output=True, text=True,
    ).stderr


def image_config(token_url: str) -> str:
    """nginx.conf as a dashboard container started with this OIDC_TOKEN_URL serves it."""
    with tempfile.TemporaryDirectory() as d:
        conf = pathlib.Path(d) / "default.conf"
        conf.write_text(NGINX_CONF, encoding="utf-8")
        # Twice: a container that restarts runs it again on the file it already changed.
        for _ in range(2):
            if said := start(conf, token_url):
                sys.exit(f"csp-check: frontend/sign-in-csp.sh complains of the image's own config: {said}")
        return conf.read_text(encoding="utf-8")


def mounted_config_problems() -> list[str]:
    """Somebody's own config, mounted over the image's. The shipped policy let no SSO sign-in
    finish from 1.5.1 to 1.44.1, so whoever had it working wrote the provider into a config
    of their own. A start must not change it, nor fail on it, and says so if the address is
    not in it."""
    def connect_src(value: str, policies: int = -1) -> str:
        return NGINX_CONF.replace("connect-src 'self';", f"connect-src 'self' {value};", policies)

    problems = []
    with tempfile.TemporaryDirectory() as d:
        for case, text, mode, warned in [
            ("the provider's origin", connect_src("https://idp.example:8443 https://errors.example"), 0o644, True),
            ("the whole address", connect_src(f"https://errors.example {TOKEN_URL}"), 0o644, False),
            ("another host in the page's policy alone", connect_src("https://errors.example", 1), 0o644, True),
            ("no policy", re.sub(r"(?m)^.*Content-Security-Policy.*$", "", NGINX_CONF), 0o644, False),
            ("the shipped policy, read-only", NGINX_CONF, 0o444, True),
        ]:
            conf = pathlib.Path(d) / f"{mode:o}{len(text)}.conf"
            conf.write_text(text, encoding="utf-8")
            conf.chmod(mode)
            said = start(conf, TOKEN_URL)
            if conf.read_text(encoding="utf-8") != text:
                problems.append(f"frontend/sign-in-csp.sh rewrites a mounted config with {case}")
            if (TOKEN_URL in said) != warned:
                problems.append(f"frontend/sign-in-csp.sh, on a mounted config with {case}, says {said!r}")
        if TOKEN_URL not in start(pathlib.Path(d) / "no-such.conf", TOKEN_URL):
            problems.append("frontend/sign-in-csp.sh, with a config of another name, does not say what it needs")
    return problems


def chart_config(token_url: str) -> str:
    """The config the chart mounts over the image's, rendered with this auth.oidc.tokenUrl."""
    values = {"backend": {"env": "demo"}, "auth": {"oidc": {"tokenUrl": token_url}}}
    return subprocess.run(
        ["helm", "template", "pg", str(ROOT / "deploy" / "helm" / "perspectivegraph"),
         "--show-only", "templates/frontend.yaml", "-f", "-"],
        input=json.dumps(values), check=True, capture_output=True, text=True,
    ).stdout


CONFIGS = {"frontend/nginx.conf": image_config, "the chart's templates/frontend.yaml": chart_config}

# Directives that must be present wherever a CSP is declared. These are the ones doing
# the work: without them the policy reads strict but permits the attack.
REQUIRED = {
    "default-src": "'self'",
    "object-src": "'none'",
    "base-uri": "'none'",
    "frame-ancestors": "'none'",
}


# The headers /graphql sets in place of the server-level set (see 3 above).
GRAPHQL_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}


def location_block(text: str, path: str) -> str | None:
    """The body of `location <path> { ... }`, up to the first line that is a bare `}`."""
    m = re.search(r"location\s+" + re.escape(path) + r"\s*\{(.*?)\n\s*\}", text, re.S)
    return m.group(1) if m else None


def inline_script_hashes(html: str) -> set[str]:
    """sha256-<base64> for every inline <script> (those without a src attribute)."""
    out = set()
    for body in re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", html, re.S):
        digest = hashlib.sha256(body.encode()).digest()
        out.add("sha256-" + base64.b64encode(digest).decode())
    return out


def policies(text: str) -> list[str]:
    return re.findall(r'add_header\s+Content-Security-Policy\s+"([^"]+)"', text)


def main() -> int:
    if not INDEX.exists():
        print(f"csp-check: {INDEX} not found", file=sys.stderr)
        return 1
    wanted = inline_script_hashes(INDEX.read_text(encoding="utf-8"))
    problems = mounted_config_problems()

    for token_url, added in ALLOWED.items():
        served = {cfg: set(policies(config(token_url))) for cfg, config in CONFIGS.items()}
        if len(set().union(*served.values())) != 1:
            problems.append(f"with the token endpoint {token_url or 'unset'}, the policies differ: {served}")
        want = f"connect-src 'self'{added};"
        for cfg, found in served.items():
            if not found or not all(want in policy for policy in found):
                problems.append(f"{cfg}: with the token endpoint {token_url or 'unset'}, a policy without `{want}`")
    for token_url in NOT_NAMEABLE:
        for cfg, config in CONFIGS.items():
            try:
                config(token_url)
            except subprocess.CalledProcessError as e:
                if "cannot name this address" not in e.stderr:
                    problems.append(f"{cfg}: {token_url!r} is refused for another reason: {e.stderr}")
            else:
                problems.append(f"{cfg}: takes {token_url!r} for a token endpoint")

    for cfg, config in CONFIGS.items():
        text = config("")
        graphql = location_block(text, "/graphql")
        if graphql is None:
            problems.append(f"{cfg}: no `location /graphql`, where the dashboard proxies the API")
        else:
            if policies(graphql):
                problems.append(
                    f"{cfg}: location /graphql declares a Content-Security-Policy - the API "
                    f"sets the GraphiQL page's own, and a second one refuses the page's files"
                )
            if "add_header" not in graphql:
                problems.append(
                    f"{cfg}: location /graphql sets no header of its own, so nginx adds the "
                    f"dashboard's policy there, which refuses the API's GraphiQL page"
                )
            for name, value in GRAPHQL_HEADERS.items():
                if not re.search(rf"add_header\s+{re.escape(name)}\s+{re.escape(value)}\s+always;", graphql):
                    problems.append(f"{cfg}: location /graphql does not set `{name} {value}`")
        found = policies(text)
        if not found:
            problems.append(f"{cfg}: serves the SPA but declares no Content-Security-Policy")
        for policy in found:
            for directive, value in REQUIRED.items():
                if f"{directive} {value}" not in policy:
                    problems.append(
                        f"{cfg}: policy is missing `{directive} {value}`"
                    )
            for h in wanted:
                if f"'{h}'" not in policy:
                    problems.append(
                        f"{cfg}: index.html has an inline script whose hash "
                        f"{h} is not allowed by the policy - the browser will refuse to run it"
                    )
            # A hash pinned here that no longer matches any script is dead weight, and
            # hides the fact that the real script is unprotected.
            for stale in re.findall(r"'(sha256-[A-Za-z0-9+/=]+)'", policy):
                if stale not in wanted:
                    problems.append(
                        f"{cfg}: policy allows {stale}, which matches no "
                        f"inline script in index.html - stale entry, remove it"
                    )

    if problems:
        for p in problems:
            print(f"csp-check: {p}", file=sys.stderr)
        return 1

    print(
        f"csp-check: {len(wanted)} inline script(s) hashed and allowed, policies agree, the sign-in's "
        f"token endpoint is allowed and nothing else, /graphql leaves the API's GraphiQL policy alone"
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.CalledProcessError as e:
        sys.exit(f"csp-check: {e.cmd[0]} failed: {e.stderr}")
