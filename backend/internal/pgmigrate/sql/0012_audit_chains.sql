-- The audit log, one chain per tenant.
--
-- audit_log holds one chain for the whole deployment: every append, whatever its tenant,
-- takes one advisory lock, so every replica's audit writes queue behind one another, and a
-- tenant's trail can only be checked by walking every other tenant's with it. Here each
-- tenant's records form a chain of their own - the tenant's, or the system's (tenant '')
-- for what belongs to no tenant: a denied credential, an alert, the retention - and an
-- append locks its own chain alone.
--
-- A record's tenant is part of its hash, so a record moved into another chain no longer
-- verifies. audit_log is left as it was, a chain earlier releases may still append to
-- during a rolling upgrade; it is verified and pruned as before, and receives nothing new
-- once they are gone.
--
-- What a chain cannot show on its own is that it was cut short, or deleted whole. So the
-- system chain records, every hour, the head of every chain that moved (audit.anchor): a
-- chain that no longer reaches its anchored record, retention apart, no longer verifies.

CREATE TABLE IF NOT EXISTS audit_chain (
    tenant    text        NOT NULL,
    seq       bigint      NOT NULL,
    at        timestamptz NOT NULL,
    action    text        NOT NULL,
    subject   text        NOT NULL DEFAULT '',
    role      text        NOT NULL DEFAULT '',
    fields    jsonb,
    prev_hash text        NOT NULL,
    hash      text        NOT NULL,
    PRIMARY KEY (tenant, seq)
);

-- Retention prunes each chain by age.
CREATE INDEX IF NOT EXISTS audit_chain_tenant_at ON audit_chain (tenant, at);

-- How far retention has pruned each chain, and the hash of the last record it removed:
-- what the first surviving record of the chain must link to (see audit_log_checkpoint).
CREATE TABLE IF NOT EXISTS audit_chain_checkpoint (
    tenant              text        PRIMARY KEY,
    pruned_through_seq  bigint      NOT NULL,
    pruned_through_hash text        NOT NULL,
    pruned_records      bigint      NOT NULL DEFAULT 0,
    pruned_at           timestamptz NOT NULL
);
