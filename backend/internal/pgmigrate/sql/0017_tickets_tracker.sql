-- Whether the tracker has a ticket, whose path it was, and what a suppressed path was called.
--
-- A ticket also goes to the tracker in TICKET_WEBHOOK_URL. When the tracker refused it, or did not
-- answer, only a line in the log said so, and asking again sent nothing. sent_at is when the
-- tracker took it. send_error is why it did not, as of the last try.
--
-- apps is the applications on the path when the ticket was opened, as a JSON list. Once a path is
-- closed nothing says whose it was, and an administrator limited to some applications could not
-- close its ticket.
--
-- route_names is the path's nodes by name, entry first, as validations keeps them (0016): a path id
-- says nothing to whoever reads the decision once the path is closed.
--
-- Both lists are text rather than jsonb, which refuses a \u0000 anywhere in it: the names are
-- ingested strings.
--
-- Nullable, and NULL is "not known": every row from before this migration, and those that an
-- earlier release writes while it still runs beside this one. Such a ticket is not sent again.

ALTER TABLE tickets ADD COLUMN IF NOT EXISTS sent_at timestamptz;
ALTER TABLE tickets ADD COLUMN IF NOT EXISTS send_error text;
ALTER TABLE tickets ADD COLUMN IF NOT EXISTS apps text;
ALTER TABLE suppressions ADD COLUMN IF NOT EXISTS route_names text;
