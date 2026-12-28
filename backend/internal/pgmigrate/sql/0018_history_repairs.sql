-- How often a tenant's attack paths were resolved, and how long they had been open each time,
-- as a sum: what the MTTR is made of.
--
-- The MTTR was read off the closed paths, and a path is one row, with its last opening. So a
-- path that came back took the time of its repair out of the mean, and no closed path could
-- ever be deleted: each release of an image gives the paths through it new ids, and every answer
-- read all of the rows. A repair is now counted once, when it happens, and stays counted. The
-- closed paths only tell a path that comes back from a new one, and the oldest of them are
-- deleted (PGStore.forget).

CREATE TABLE IF NOT EXISTS history_repairs (
    tenant  text             PRIMARY KEY,
    repairs bigint           NOT NULL,
    seconds double precision NOT NULL
);

-- The repairs so far, as the closed paths tell them. A clock that was set back could date one
-- before the opening: it counts as a repair that took no time.
INSERT INTO history_repairs (tenant, repairs, seconds)
SELECT tenant, count(*), sum(GREATEST(EXTRACT(EPOCH FROM resolved_at - first_seen), 0))
FROM history_paths
WHERE resolved_at IS NOT NULL
GROUP BY tenant
ON CONFLICT (tenant) DO NOTHING;
