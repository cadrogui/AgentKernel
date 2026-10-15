# ADR-0042 · Framework de verificadores en el sandbox

Estado: aceptada · Fecha: 2026-10-15 · Reemplaza el verificador mínimo provisional de ADR-0018

## Contexto
E8-S1 pide que "terminado" lo decida código: un `trait Verifier` con veredicto estructurado, verificadores de CI de GitHub, tests, diff y comandos, composición por rol, y que un fallo bloquee `done` y reencole con el veredicto en L2. El verificador de ADR-0018 corría un `sh -c` en el host, sobre archivos que escribió el agente, y devolvía un enum sin evidencia.

## Decisión

**Crate `ak-verifiers`** (plano de ejecución, depende de `ak-drivers`; el scheduler no lo conoce). `trait Verifier` (`name`, `kind`, `verify → CheckResult`) y `Suite` (Composite). `CheckResult { name, kind, passed, reason, evidence }`; `Verdict { passed, checks }` pasa solo si pasan todos. Motivos (`FailReason`): `run_failed`, `unverifiable`, `exit_code`, `timeout`, `sandbox_error`, `forbidden_path`, `diff_too_large`, `diff_unavailable`, `ci_failed`, `ci_unavailable`, `missing_ref`, `unfulfilled_obligation`.

**Reglas de la suite.** Si la corrida falló, no corre nada (`run_failed`). Sin verificadores ni obligaciones, pasa solo `completed` (`max_turns` es `unverifiable`). Con verificadores, corren todos en orden aunque uno falle (la evidencia completa va al wake siguiente).

**Declaración.** `[[verifiers]]` en `roles/*.toml` (revisado por humanos), validado al arrancar el worker (un spec inválido no arranca): `kind = "command"` (`run`), `kind = "diff"` (`base`, `dir`, `forbidden_paths`, `max_files`, `max_changed_lines`) y `kind = "github_checks"` (`repo`); `timeout_secs` opcional (1..3600, si no `AK_VERIFY_TIMEOUT_SECS`), hasta 20 por rol, nombres únicos `[a-z0-9_-]`. `base`, `dir` y `repo` se validan por caracteres porque van a un script o a una URL. El `verify_command` del rol y el `verify_cmd` del issue (solo de eventos `source = internal`, ADR-0018) se suman como verificador `verify_cmd`; el del issue manda sobre el del rol. `terraform plan` y `kubectl --dry-run=server` son `command` hasta que haya aserciones propias.

**Obligaciones de la política.** Los `@verifiers` de las decisiones `allow` (`policy.decided`, ADR-0038) de la correlación del issue tienen que coincidir con el nombre o el `kind` de un verificador de la suite; si no, `unfulfilled_obligation`. Así la clase de riesgo compone verificadores (R2 en prod exige `canary`, que llega con E8-S2) y una obligación solo puede endurecer.

**En el sandbox, nunca con más privilegios que el agente.** `SandboxExec` usa el mismo `Launcher` de la corrida con `Invocation::verifier = true`. En Docker: contenedor propio `ak-verify-<run_id>` con las etiquetas `ak.owner` y `ak.run_id` (el reconciliador lo elimina si el worker muere), `--user agent`, `--cap-drop ALL` sin `SETUID`/`SETGID` ni relay, mismo seccomp, límites y red que el agente, el `cwd` de la corrida montado en `/workspace`, y entorno vacío (sin las credenciales del agente). En host: grupo de procesos propio con `PATH` y `HOME` de la corrida (el modo host no es una frontera, ADR-0018). El tope de tiempo mata el contenedor o el grupo y cuenta como `timeout` (fail). stdout y stderr se leen con tope: se guarda una cola de 1 KiB por salida, redactada con el entorno del agente; lo demás se descarta al leer.

**Diff.** `git` corre en el sandbox con un índice temporal (`read-tree <base>` + `add -A`; el índice del agente no cambia) y `diff --cached --numstat -z --no-renames` contra `base`: ve cambios commiteados, sin commitear y archivos nuevos. Las reglas se evalúan en el worker. Sin repo o sin `base`, `diff_unavailable`.

**CI de GitHub.** `GET /repos/{repo}/commits/{sha}/check-runs` (`AK_GITHUB_API_URL`, token opcional `AK_GITHUB_TOKEN` con header sensible, sin redirecciones, cuerpo ≤ 2 MiB, una página de 100). El commit es el `head_sha` del último evento `source = github` del issue (de origen o asociado): nunca lo elige el agente; sin él, `missing_ref`. Un check terminado en algo distinto de `success`/`neutral`/`skipped` es `ci_failed` con la lista; con checks sin terminar (o ninguno todavía) se vuelve a consultar cada `AK_CI_POLL_SECS` hasta el tope: vencido, `timeout`; si la API no respondió, `ci_unavailable`. Los tests usan un GitHub falso local.

**Persistencia e integración.** Tabla `verifications` (migración `20261015130000`): una fila por corrida (`run_id` único), `passed` y `verdict` JSON (CHECK con `COALESCE`: coherencia `passed`, `checks` lista, ≤ 64 KiB). Append-only con guardas de las dos caras (L-067): la app solo tiene SELECT/INSERT; el trigger rechaza UPDATE/DELETE/TRUNCATE (también al dueño) y en el INSERT exige corrida terminada del mismo issue y el issue en `verifying`, y fija `tenant_id` y `created_at`. `Scheduler::record_verification` inserta la fila y aplica `verification_passed` o `verification_failed` en la misma transacción. El paso a `done` emite `issue.done` (ignorado por el router, como el resto de `issue.*` internos). El wake siguiente recibe los checks fallidos del último veredicto en L2, en la sección cercada `verdict`. Objetivos (E8-S3): métrica `verifier` nueva `verifications_passed_pct` sobre los veredictos de los issues del objetivo.

## Consecuencias
- `verify::Verdict` del worker desaparece: `RunReport::verdict` es `ak_verifiers::Verdict`.
- Cada verificador en Docker suma el arranque de un contenedor (~0,5 s) y su eliminación.
- `ak-verifiers` usa `reqwest` con rustls (la API de GitHub es https).

## Riesgos aceptados y pendientes
- El diff se calcula sobre el repo del agente: un agente adversarial controla `.git` (refs, filtros `clean`, excludes) y puede ocultar cambios. El diff protege contra errores; la garantía adversarial es el diff del PR en la forja (E8-S4 o posterior).
- Un worker que comparte `spool_ref` con otro (mismo host y directorio) puede ver eliminado por la recuperación ajena el contenedor de un verificador en curso: el resultado es `fail` (falla cerrado).
- En modo host, un proceso que escape del grupo con `setsid` retiene el pipe: el lector se abandona tras 2 s y la evidencia puede quedar incompleta.
- El token de GitHub es del worker, no efímero: pasa al broker (E6-S4) con `checks:read` cuando exista.
- CI con más de 100 check runs: `ci_unavailable` hasta paginar.
