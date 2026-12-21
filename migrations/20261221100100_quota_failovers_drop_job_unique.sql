-- T-13a (ADR-0075 §4): un job crítico que salió por failover y vuelve a `queued` (por parada de
-- emergencia, lease vencido o cuota diferida) conserva el mismo `job_id`. Al re-despacharse bajo
-- el mismo hold, el segundo `INSERT` en `quota_failovers` chocaba contra `UNIQUE (job_id)`
-- (23505). Se quita la unicidad de `job_id` y se deja un índice no único; `run_id` y
-- `quota_failovers_one_per_slot` siguen siendo únicos y el trigger sigue contando cada corrida
-- contra `max_runs_per_hold`.

ALTER TABLE quota_failovers DROP CONSTRAINT quota_failovers_job_id_key;
CREATE INDEX quota_failovers_job_id ON quota_failovers (job_id);
