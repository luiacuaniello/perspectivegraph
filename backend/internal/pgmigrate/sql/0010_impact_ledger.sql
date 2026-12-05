-- The impact ledger: what the engine's own pull-request feedback compares a pass with.
--
-- The ledger decides which routes a commit status and a PR comment count against a
-- commit: those that appeared, or got likelier, between the pass before the commit arrived
-- and the pass after. That needs a "before", and it lived in memory - so a restart, a
-- deploy or a replica that had just started judged every commit already in the graph by
-- the per-commit rule, where every route through it counts. A rolling update turned
-- statuses red that the merge gate had passed.
--
-- One row per tenant: the routes of the last pass and the commits it carried, as the
-- leader last saved them after a pass. Every replica loads them at startup.
--
-- The state is JSON held as text rather than jsonb: a route is keyed by two node ids,
-- which are ingested strings, and jsonb refuses a \u0000 anywhere in a document - one
-- planted id would stop the tenant's ledger from ever being saved again.

CREATE TABLE IF NOT EXISTS impact_ledger (
    tenant   text        PRIMARY KEY,
    state    text        NOT NULL,
    saved_at timestamptz NOT NULL DEFAULT now()
);
