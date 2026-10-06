-- Esqueleto (ADR-0018, re-QA N3): dónde quedó el spool local de la corrida
-- ("<host>:<AK_WORKSPACES_DIR>"). La recuperación de un worker solo mira las corridas cuyo spool
-- está en su host y su directorio, así que corridas de otros hosts no tapan las propias.
-- No es parte de la máquina de estados: no lleva guarda de transición (L-067 no aplica). La
-- aplicación ya tiene UPDATE sobre `runs` (20261006120000).
ALTER TABLE runs ADD COLUMN spool_ref text;

CREATE INDEX runs_spool_ref_started_idx ON runs (spool_ref, started_at)
    WHERE spool_ref IS NOT NULL;
