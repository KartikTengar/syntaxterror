-- The append-only guard, shared by the audit trail and the disposition
-- history.
--
-- The function is written against ``to_jsonb(OLD)``/``to_jsonb(NEW)`` and
-- not against named columns, because the two tables it guards do not
-- have the same columns: ``audit_events`` has ``artifact_id``,
-- ``finding_dispositions`` does not. A version that named the columns
-- raised "record old has no field artifact_id" on the second table
-- instead of refusing the change.
--
-- The rule: an UPDATE may only *unlink* a row from its parent. Every
-- other column has to be identical, and a reference may only go from a
-- value to NULL — never from NULL to a value, and never from one value
-- to another.
--
-- A DELETE is always refused.
--
-- There is no escape hatch. An earlier draft let a session setting
-- switch the guard off; a session setting is ordinary, so the
-- application could have set it and altered its own history. The
-- rollback does not need one: it drops the trigger first.
--
-- This is not a cryptographic tamper-proof guarantee, and it is not
-- claimed to be: an operator with the database credentials can drop the
-- trigger. What it guarantees is that the application cannot alter its
-- own history.
CREATE OR REPLACE FUNCTION droidtrace_refuse_append_only_mutation()
RETURNS trigger AS $$
DECLARE
    old_row jsonb := to_jsonb(OLD);
    new_row jsonb := to_jsonb(NEW);
    changed text[];
    column_name text;
BEGIN
    IF TG_OP <> 'UPDATE' THEN
        RAISE EXCEPTION
            '% is append-only: % is refused', TG_TABLE_NAME, TG_OP
            USING ERRCODE = 'restrict_violation';
    END IF;

    changed := COALESCE(
        ARRAY(
            SELECT key
            FROM jsonb_object_keys(old_row) AS key
            WHERE (old_row -> key) IS DISTINCT FROM (new_row -> key)
        ),
        ARRAY[]::text[]
    );

    FOREACH column_name IN ARRAY changed LOOP
        -- The one permitted change: the unlink that the deletion of a
        -- case or of an artifact causes. Both foreign keys are ON DELETE
        -- SET NULL, so removing the parent nulls the reference in its
        -- rows, and that is an UPDATE.
        --
        -- The value is read with ``->>`` and not with ``->``: a JSON null
        -- is not SQL NULL, so ``->`` would see a nulled reference as a
        -- value and refuse the very unlink it is meant to permit.
        IF column_name IN ('case_id', 'artifact_id')
           AND old_row ->> column_name IS NOT NULL
           AND new_row ->> column_name IS NULL
        THEN
            CONTINUE;
        END IF;

        RAISE EXCEPTION
            '% is append-only: % of % is refused',
            TG_TABLE_NAME, TG_OP, column_name
            USING ERRCODE = 'restrict_violation';
    END LOOP;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
