-- What an open attack path is open by.
--
-- The analyzer lists the likeliest path between an entry and a sensitive asset. A path that a
-- likelier one between the same two overtakes leaves the list and is still open, and the
-- history had no way to know: it recorded a resolution that never happened, and the path came
-- back as a new one, with a new age. legs is what a later pass looks for in the graph to tell
-- the two apart: a hash of the entry, of the asset and of each hop, in the analyzer's encoding.
--
-- Nullable, and NULL is "not known": an earlier release that still runs during a rolling
-- upgrade records its passes without it. Such a path is resolved as soon as it is not listed,
-- as it always was. It is emptied when a path is resolved: only an open one is asked about.

ALTER TABLE history_paths ADD COLUMN IF NOT EXISTS legs text;
