-- T-18c-1 (ADR-0077 §6): valores de enum nuevos y tipo `pr_watch_state`.
-- Van en su propia migración porque en Postgres un valor recién agregado a un enum no puede
-- usarse en la misma transacción en que se crea.

ALTER TYPE issue_state ADD VALUE IF NOT EXISTS 'awaiting_pr';
ALTER TYPE block_reason ADD VALUE IF NOT EXISTS 'pr_closed';
ALTER TYPE block_reason ADD VALUE IF NOT EXISTS 'pr_review_limit';

CREATE TYPE pr_watch_state AS ENUM ('waiting', 'merged', 'closed', 'superseded', 'blocked');
