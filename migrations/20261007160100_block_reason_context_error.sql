-- E10-S1 (re-QA): un error al compilar el contexto (presupuesto insuficiente para una sección
-- obligatoria, deriva de L0) no se arregla reintentando. El job pasa a `failed` y el issue a
-- `blocked` con este motivo, sin pasar por el camino de lease vencido. Los guardas de `issues`
-- no cambian: `block_reason` sigue existiendo si y solo si el estado es `blocked`.
ALTER TYPE block_reason ADD VALUE IF NOT EXISTS 'context_error';
