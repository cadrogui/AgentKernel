-- Migración inicial mínima (E0-S2, R6): exige Postgres 16 y no crea tablas.
-- Las tablas del modelo de datos (docs/ARCHITECTURE.md §7) entran con sus historias, desde E1-S1.
-- Ninguna extensión hace falta todavía: gen_random_uuid() es nativa desde Postgres 13.
DO $$
BEGIN
    IF current_setting('server_version_num')::int < 160000 THEN
        RAISE EXCEPTION 'AgentKernel requiere Postgres 16 o superior (encontrado %)',
            current_setting('server_version');
    END IF;
END
$$;
