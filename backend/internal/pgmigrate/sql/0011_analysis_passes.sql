-- The analysis passes, shared among the replicas.
--
-- A tenant is analysed by one replica at a time, the holder of its lease; every other
-- replica serves the passes it publishes here rather than computing the same passes again.
-- With one tenant per replica or fewer, N replicas used to do the work N times, each
-- needing the CPU of a single-replica deployment.
--
-- A pass is a row, written in two steps, as the analyzer publishes it: when its paths are
-- known (gate: what the merge gate reads), and when its risk simulation lands (rest: the
-- rest of what the API serves). The pass that completes deletes the tenant's passes before
-- it, so a tenant has two rows at most: the pass the API serves, and a newer one the gate
-- already reads. seq grows with every pass of the tenant, whichever replica computed it.
--
-- The payloads are the analyzer's gzip-compressed JSON: a large tenant's paths are
-- megabytes, and every replica reads them. bytea rather than jsonb, as the impact ledger's
-- text: ingested ids are in them, and jsonb refuses a \u0000 anywhere in a document.

CREATE TABLE IF NOT EXISTS analysis_passes (
    tenant        text        NOT NULL,
    seq           bigint      NOT NULL,
    graph_version bigint      NOT NULL,
    analyzed_at   timestamptz NOT NULL,
    gate          bytea       NOT NULL,
    rest          bytea,
    published_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, seq)
);
