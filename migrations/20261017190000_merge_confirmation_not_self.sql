-- E8-S5, QA (ADR-0052): un merge hecho por la identidad del agente (`subject.self_actor`) solo
-- confirma un pedido que la plataforma intentó mergear (emitió su credencial antes del `PUT`).
-- Sin eso, el agente podía mergear desde otra corrida, con su propia credencial, un PR que
-- esperaba revisión humana, y el issue quedaba `done`. Un merge de una persona sigue
-- confirmando (aprobar y mergear a mano es una revisión humana). Redefine la función de
-- 20261017170100 (única definición); la cara de Rust es `Scheduler::merge_step`.
CREATE OR REPLACE FUNCTION merge_confirmation_matches(p_event_id uuid, p_mr merge_requests)
RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.events e
        WHERE e.id = p_event_id
          AND e.tenant_id = p_mr.tenant_id
          AND e.source = 'github'
          AND e.kind = 'pr.closed'
          AND e.payload -> 'merged' = 'true'::jsonb
          AND e.subject ->> 'repo' = p_mr.repo
          AND p_mr.pr_number IS NOT NULL
          AND e.subject -> 'pr' = to_jsonb(p_mr.pr_number)
          AND e.payload ->> 'head_sha' = p_mr.head_sha
          AND (COALESCE(e.subject -> 'self_actor' = 'true'::jsonb, false) = false
               OR EXISTS (SELECT 1 FROM public.credentials_issued c
                          WHERE c.merge_request_id = p_mr.id))
    )
$$;
