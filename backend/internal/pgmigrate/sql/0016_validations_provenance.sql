-- Whose prediction a verdict carries, what its path was called, and which asset the path leads to.
--
-- A verdict can name a path that the engine does not list: the self-test's, one with a typing
-- error, one that was closed before the test was filed. Its score is then the one that came with
-- it, and a precision or a calibration that counts it is not about the engine. predicted_by is
-- "engine" or "sender", and the figures leave the second out.
--
-- route_names is the path's nodes by name, entry first, as a JSON list. A path id says nothing to
-- whoever reads the verdict a year later, when the path is closed. Held as text rather than jsonb,
-- which refuses a \u0000 anywhere in it: the names are ingested strings.
--
-- asset_id is the sensitive asset at the end of the path. A verdict on the asset (scope target) is about
-- that one, whichever of the paths to it the verdict names, and two assets can have one name.
--
-- Nullable, and NULL is "not known": every verdict recorded before this migration, and those that an
-- earlier release records while it still runs beside this one. They count as they always did.

ALTER TABLE validations ADD COLUMN IF NOT EXISTS predicted_by text;
ALTER TABLE validations ADD COLUMN IF NOT EXISTS route_names text;
ALTER TABLE validations ADD COLUMN IF NOT EXISTS asset_id text;
