-- E11-S2 (ADR-0072): un issue bloqueado porque el router de modelos no encontró ningún perfil
-- del rol con un modelo elegible (con precio y sin retirar). Reintentar no lo arregla: es un
-- cambio humano en roles/ y en la tabla del router. Va sola: un valor nuevo de enum no se puede
-- usar en la misma transacción.
ALTER TYPE block_reason ADD VALUE IF NOT EXISTS 'model_unavailable';
