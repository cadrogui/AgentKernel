-- E3-S1 (ADR-0019) y deuda R2 del esqueleto: qué hay que matar de cada corrida vive en la base,
-- no en el spool. La recuperación lo lee de acá; el agente no puede escribirlo (en Docker no
-- alcanza la base; en modo host el entorno no lleva credenciales de la base).
--   sandbox             'host' (grupo de procesos) o 'docker' (contenedor por corrida)
--   sandbox_pgid        grupo de procesos de la CLI (modo host)
--   sandbox_container   nombre del contenedor (modo docker; etiqueta ak.run_id)
--   sandbox_released_at cuándo se confirmó muerto: después no se vuelve a matar ese pid
--   driver_outcome      resultado del driver con su motivo (completed, max_turns, oom,
--                       timeout, ...), más fino que `outcome`
-- No es parte de la máquina de estados (L-067 no aplica). La aplicación ya tiene UPDATE sobre
-- `runs` (20261006120000).
ALTER TABLE runs
    ADD COLUMN sandbox text,
    ADD COLUMN sandbox_pgid integer,
    ADD COLUMN sandbox_container text,
    ADD COLUMN sandbox_released_at timestamptz,
    ADD COLUMN driver_outcome text,
    ADD CONSTRAINT runs_sandbox_ref_check CHECK (
        sandbox IS NULL
        OR (sandbox = 'host' AND sandbox_pgid > 1 AND sandbox_container IS NULL)
        OR (sandbox = 'docker' AND sandbox_container IS NOT NULL)
    );
