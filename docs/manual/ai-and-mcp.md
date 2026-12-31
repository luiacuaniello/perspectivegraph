# AI assistant and MCP

*Part of the [PerspectiveGraph manual](../MANUAL.md).* Asking the attack surface questions in plain language, and letting an agent query it.

## Ask your attack surface (AI-native - Claude or HuggingFace)

Set `ANTHROPIC_API_KEY` and the dashboard grows an **AI assistant** powered by
Claude (`claude-opus-5`, or the model in `ANTHROPIC_MODEL`):

- **Natural-language Q&A** - *"which internet-exposed path reaches customer PII
  fastest?"* - answered from the live graph.
- **Executive summary** - a board-ready brief of the current posture: the headline
  risk, what's actively exploited, the top fix.
- **Explain (AI)** - a plain-English walk-through of any single path and the one
  most effective fix, on the path detail.

Every answer is **grounded** in the tenant's actual attack paths - the model is
handed a compact, capped context, so it summarizes your data rather than inventing
assets. The questions and the summary get what the board shows: the first of the open paths,
what a test found on them, and the first three fixes of the plan. Suppressed paths are counted
there, not described. The transport is a **hand-rolled** call to Anthropic's `/v1/messages` (no
SDK, no new dependencies - the engine stays pure-Go and auditable). Before the first analysis
there is nothing to summarize, and the questions and the summary answer 503 with the reason.

With each fix the model gets how many paths stay open after it, and what is still to fill in if it
is a draft. Where no path is open, the model is told whether that is an all-clear. It is not one when
no asset is marked sensitive, for example: then there was nothing to search a path to.

The engine asks for an answer without thinking, because it hands the model all the data. Some
models cannot turn thinking off, Opus 5.5 and later among them. Those are asked at the lowest
effort, and what they think counts against `AI_MAX_TOKENS`: raise it if answers come back cut, or
not at all.

**Who may ask, and how often.** Each answer is a paid call to the model provider, so
the `/ai/*` endpoints need a signed-in caller: on a read-only public instance
(`API_ANONYMOUS_ROLE=viewer`) anonymous visitors get 403, and `aiEnabled` answers
`false` for them so the dashboard does not offer the buttons. They also have a rate limit
of their own, `AI_RATE_PER_MIN` (default 10 per client per minute), on top of
`API_RATE_RPS`. With auth off entirely - the local demo - everyone may ask.

You may ask that many questions one after the other. After that there is one more every six seconds
(60 divided by the limit), and a refused call (429) says in `Retry-After` in how many seconds to come
back. A client is an address, so an office behind one address shares the limit.

**Prefer a free model?** If you don't set `ANTHROPIC_API_KEY` but set `HF_TOKEN`
(a free [HuggingFace](https://huggingface.co/settings/tokens) access token), the
same features run against HuggingFace's OpenAI-compatible Inference router instead.
Pick the chat model with `HF_MODEL` (default `meta-llama/Llama-3.1-8B-Instruct`),
and point `HF_BASE_URL` at any OpenAI-compatible endpoint (Together, Groq, a local
Ollama, …) to use those. Anthropic takes precedence when both are set; everything
else (grounding, audit, the dashboard UI) is identical.

A model on a CPU can be slow. The engine waits 90 seconds for its answer, and an ingress or a load
balancer in front may give up sooner: ingress-nginx does after 60 seconds, unless it has the
annotation `nginx.ingress.kubernetes.io/proxy-read-timeout: "100"` (Helm: `ingress.annotations`).

**Every answer names the model that wrote it.** The `/ai/*` responses carry `provider`
and `model` alongside `answer`, and the dashboard prints them under the text. It names the model
above the first question too, because the attack paths are sent to it (`aiModel` in GraphQL). This is
not decoration: prose reads with the same authority whichever backend produced it, and
these two are not interchangeable — an 8B model writing a board-level risk brief is a
different thing from Opus writing one, and only the reader can decide what that is worth
to them. Withholding it would be the same false confidence the engine refuses to produce
for a score it cannot back up. For the same reason the model is told, in every system
prompt, that the probabilities in its context are the engine's own estimates rather than
measurements — the caveat the MCP tool descriptions already give an agent, said here to
the layer that writes for humans.

**An answer can be cut.** `AI_MAX_TOKENS` (default 4096) is the longest answer the engine asks for.
One that reaches it, or the end of what the model can hold, stops in the middle. It comes with
`"truncated": true`, and the dashboard says under the text that the end is missing. Ask for less, or
raise the limit. A model that thinks first can reach the limit before it writes a word: then there is
no answer, and the error (502) says to raise `AI_MAX_TOKENS`.

Because the graph *is* the org's attack map, sending a compacted view of it to an
external model is a deliberate opt-in: the feature is off until you set the key,
and **every AI call is audited** (`ai.query` / `ai.summary` / `ai.explain`) into
the same tamper-evident log as the rest of the read path. The record says who asked, which
model, and the `outcome`. A call that failed (`error`) is recorded too, because the paths
were in the request.

## Letting an agent query it (MCP)

A language model is weak at exactly what this engine is good at: it cannot enumerate thousands
of edges reliably, it does not run Dijkstra, and asked for "the attack paths in my account" it
will produce plausible routes that do not exist. So the engine speaks
[MCP](https://modelcontextprotocol.io) - an agent calls it and reasons over answers it could not
have invented. In a checkout `make mcp` does the same as this:

```bash
perspectivegraph mcp --api http://localhost:8080
```

```json
{"mcpServers": {"perspectivegraph": {
  "command": "perspectivegraph",
  "args": ["mcp", "--api", "http://localhost:8080"]}}}
```

No engine running? `perspectivegraph mcp --api https://demo.a3thinker.it` answers every tool -
`simulate_fix` included - from the public demo's sample data, with no credential.

Eight tools: `get_posture`, `list_attack_paths`, `explain_attack_path`, `routes_to_target`,
`list_fixes`, **`simulate_fix`**, `search_assets`, `get_score_trust`. The one worth the
integration is `simulate_fix` - it re-runs the whole simulation with the given edges cut and
reports what actually changes, settling "would this help" with a deterministic counterfactual
instead of an argument.

Every tool says what it returns as well as what it takes: an `outputSchema` naming each field
and what it means, and the result as `structuredContent` beside the text. A client can hold a
result to it, and an agent does not plan its next call on a field name it guessed. The schemas
are kept by hand next to the queries, so a test runs each tool against the real engine and fails
on a field returned and not declared, or declared and not returned.

Five things an agent would otherwise find out by getting them wrong:

- **No open route is not always good news.** `get_posture` says in `notAllClear` when nothing was
  searched for, when a sensitive asset is itself open to the internet, and when a route that your
  token does not list leads to one. An engine before 1.45.0 does not have the field.
- **`list_attack_paths` returns a page.** `nextOffset` is set when more routes exist, and passed
  back as `offset` it returns the next ones. Suppressed routes are listed too, marked
  `suppressed`. An engine that predates paging still serves the first page, and says so when
  asked for the second.
- **`routes_to_target` returns each route with its hops.** The engine ranks the best route from
  each entry point to each target, and after a suppressed or refuted one the next best; the
  other alternates this tool finds are in no ranking, so
  `explain_attack_path` cannot look them up. Their hops go straight to `simulate_fix`.
- **An id is exact, a name may not be.** Two accounts can each have a role `platform-admin`.
  `routes_to_target` and `simulate_fix` refuse a name that several assets have, and the error lists
  their ids. `get_posture` gives the id of each sensitive asset beside its name.
- **A failed call says whether to try again.** A refused token will be refused again and only
  whoever launched the server can change it; a rate limit and an engine that is down pass.

The surface is **read-only**: nothing suppresses a path, opens a PR or records a verdict,
because an agent that can silently accept a risk is a liability rather than a feature. Every
tool declares that on the wire (`readOnlyHint`), so a host can decide what to run unattended
without taking this paragraph's word for it - and a test fails if a tool is ever added without
that decision. The descriptions also tell the model the scores are expert estimates, and to call
`get_score_trust` before quoting one as a probability. Every tool is run against the real engine
in the test suite, not only a stub, so a query naming a field the schema lacks fails the build
instead of an agent's call. `search_assets` asks the engine whether full-text search is on:
without OpenSearch an agent is told so, instead of receiving an empty result that reads as "no
asset by that name".

The server is in the official [MCP Registry](https://registry.modelcontextprotocol.io) as
`io.github.luiacuaniello/perspectivegraph`, published from every stable release, and on
[Glama](https://glama.ai/mcp/servers/luiacuaniello/perspectivegraph), which builds it, inspects
the tools it exposes and grades their definitions - a grade of the MCP surface, not of the
engine's scores.
