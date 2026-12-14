DO $cleanup$
DECLARE
    target_count bigint;
    target_fingerprint text;
BEGIN
    CREATE TABLE IF NOT EXISTS public.kirra_migrations (name text PRIMARY KEY);
    LOCK TABLE public.messages IN SHARE ROW EXCLUSIVE MODE;
    IF EXISTS (
        SELECT 1 FROM public.kirra_migrations WHERE name = 'incident-cleanup-enc1-2026-12'
    ) THEN
        RETURN;
    END IF;

    SELECT count(*), md5(string_agg(id::text, ',' ORDER BY id))
    INTO target_count, target_fingerprint
    FROM public.messages
    WHERE text LIKE 'enc1:%';

    IF target_count <> 189 OR target_fingerprint IS DISTINCT FROM 'a3a820ede823e4e4f3b859c826ac8f4f' THEN
        RAISE EXCEPTION 'Encrypted message cleanup stopped: the confirmed set has changed.';
    END IF;

    DELETE FROM public.messages WHERE text LIKE 'enc1:%';
    INSERT INTO public.kirra_migrations(name) VALUES ('incident-cleanup-enc1-2026-12');
END
$cleanup$;
