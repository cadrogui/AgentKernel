-- E3-S4 (ADR-0057): herramientas largas en background. Valores de enum nuevos, solos en su
-- migración: un valor nuevo no se puede usar en la misma transacción en la que se agrega.
--   issue_state 'awaiting_tool'   la corrida terminó delegando una herramienta larga.
--   run_outcome 'awaiting_tool'   la corrida que la delegó (cerrada, con handoff).
--   requeue_reason 'tool_completed'  la herramienta terminó: su resultado es el trabajo del wake.
--   block_reason 'tool_limit'     el issue encadenó demasiadas herramientas largas seguidas.
ALTER TYPE issue_state ADD VALUE IF NOT EXISTS 'awaiting_tool' BEFORE 'done';
ALTER TYPE run_outcome ADD VALUE IF NOT EXISTS 'awaiting_tool';
ALTER TYPE requeue_reason ADD VALUE IF NOT EXISTS 'tool_completed';
ALTER TYPE block_reason ADD VALUE IF NOT EXISTS 'tool_limit';
