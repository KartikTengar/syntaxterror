-- The row-level guard in ``append_only_trigger.sql`` does not see a
-- TRUNCATE: a TRUNCATE fires no row trigger, and it empties the
-- table. This statement-level guard refuses it. Without it,
-- "append-only" would have held for every UPDATE and every DELETE
-- and not for the one statement that removes the most.
CREATE OR REPLACE FUNCTION droidtrace_refuse_append_only_truncate()
RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION
        '% is append-only: TRUNCATE is refused', TG_TABLE_NAME
        USING ERRCODE = 'restrict_violation';
END;
$$ LANGUAGE plpgsql;
