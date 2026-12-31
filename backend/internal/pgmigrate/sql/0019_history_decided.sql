-- What the alerts compare a pass with: which open paths were decided on, and whether there was a pass.
--
-- The list has the likeliest path between two assets and, behind one that is suppressed or refuted, the
-- next. Such a next one is news when it opened since the last pass, and is none when a decision taken
-- since is what brought it into the list. decided_at is what tells the two apart: it is last_seen where
-- the path was decided on when a pass last listed it. An earlier release does not list what is behind such
-- a path. It moves last_seen alone, and so its passes say that nobody had decided: those before the
-- upgrade, those of a replica that takes a turn during it, and those after a return to that release.
--
-- A tenant's row in history_repairs says that a pass of it was recorded, and so comes with the first one,
-- without a repair too. Where no path is open and there is no row, nobody has looked yet, and the paths
-- that the next pass finds are not new. The tenants that an earlier release recorded passes of get
-- their row here.

ALTER TABLE history_paths ADD COLUMN IF NOT EXISTS decided_at timestamptz;

INSERT INTO history_repairs (tenant, repairs, seconds)
SELECT tenant, 0, 0 FROM history_paths
UNION
SELECT tenant, 0, 0 FROM history_posture
ON CONFLICT (tenant) DO NOTHING;
