-- E12-S1 (ADR-0071): los pushes propios de una corrida (`verifications::agent_pushes` y
-- `agent_push_commits`) salen de GitHub y de GitLab. El índice parcial de 20261017120000 solo
-- cubría `source = 'github'`; este cubre las dos forjas con el mismo predicado que la consulta.
CREATE INDEX events_forge_push ON events (tenant_id, received_at)
    WHERE source IN ('github', 'gitlab') AND kind = 'push';

DROP INDEX events_github_push;
