# Pendientes de revisión humana

Lista viva de lo que necesita una decisión o revisión de Mikel. La mantiene el coordinador: se agrega cada ítem al aparecer y se tacha al resolverse. Los agentes siguen trabajando en todo lo demás; nada de esta lista frena el resto del backlog salvo donde se indica.

Última actualización: 2026-10-16.

## Urgentes (tienen fecha)

| # | Qué | Por qué urge | Recomendación |
|---|---|---|---|
| H0 | **Incidente del 2026-10-06: un agente de QA ejecutó casos de ataque en tu Mac** | Un here-doc se cerró antes de tiempo y corrieron unas 750 invocaciones de `aws iam delete-user` y un `curl … \| sh` contra un dominio que no resuelve. Todas fallaron: el perfil AWS por defecto no tiene claves y no hay variables `AWS_*`. El coordinador verificó que `~` está intacto, que `core.sshCommand` no está definido y que no quedaron procesos | Revisar si `~/.aws/credentials` tiene perfiles con nombre con permisos de IAM y, si te deja más tranquilo, mirar CloudTrail por `DeleteUser` del 2026-10-06 (no debería haber nada: la CLI no llegó a autenticarse). Regla nueva en CLAUDE.md (L-078) |
| H1 | **E0-S5 · baseline con Paperclip + RTK** | La corrida tenía que arrancar el 2026-10-08 para cerrar S0. Sin baseline no hay gate del MVP | Elegir y sanitizar 20–30 issues, montar Paperclip, correr una semana. Definiciones ya aprobadas en `docs/evals/README.md` |
| H2 | **Retiro de Claude Haiku 4.5** (anunciado para no antes del 2026-10-15) | La CLI lo usa para llamadas auxiliares y está en `policies/prices.toml` | Revisar en la primera corrida real qué modelo auxiliar usa la CLI; actualizar precios y versión |

## Archivos protegidos (invariante 7, CODEOWNERS)

| # | Archivo | Estado | Qué revisar |
|---|---|---|---|
| D2 | `infra/versions.toml` | PROVISIONAL | Versiones (claude 2.1.285, rtk 0.46.0, gh 2.100.0, terraform 1.5.7), digest de la imagen base y sha256; falta kubectl. **Diferido por el usuario al final** |
| D3 | `policies/prices.toml` | BORRADOR | Precios oficiales consultados el 2026-10-06; QA los contrastó con la página oficial y coinciden. Recomiendo aprobar |
| D4 | `policies/routing.toml` | No existe; la tabla vive en `crates/rules/fixtures/routing.toml` | Reglas del router (E2-S1): qué evento crea, actualiza o anota un issue, y con qué ventana de coalescing. Al aprobar, se mueve a `policies/` |
| D5 | `policies/risk.toml` y `policies/risk_cases.toml` | BORRADOR (rama E5-S2/E6-S1, devuelta por QA) | Clasificación R0–R3 de comandos y planes de Terraform. QA encontró 37 comandos R3 clasificados por debajo; se agregan como casos de regresión. Revisar sobre todo qué cuenta como R3 y la regla "ante la duda, hacia arriba". Decisión abierta: `git clean -fdx`, `git reset --hard` y `git branch -D` locales quedaron en R2 (solo destruyen trabajo local del workspace); pasarlos a R3 es una línea |
| D6 | `roles/` (rol real) | `roles/demo.toml.example` y, desde el 2026-10-08, borradores `dev`, `sre`, `reviewer` y `security` (`.toml.example`) destilados de agency-agents (MIT, commit `f99f6aa`) y, para `dev`, `reviewer` y `security`, de gstack (MIT, ADR-0036); origen y criterio en `roles/ORIGEN-agency-agents.md` | Revisar los charters y elegir `verify_command`, modelo y `max_turns`; para usar uno, copiarlo a `roles/<nombre>.toml` en un PR. Para la primera corrida real alcanza con `dev` |
| D7 | `.github/CODEOWNERS` | Handle supuesto `@mikelcarozzi` | Confirmar el usuario de GitHub cuando haya remoto (los commits salen con `cadrogui@gmail.com`) |
| D8 | `infra/egress/` (allowlist del proxy del sandbox) | En main (E3-S1) | Allowlist de egress del sandbox (hoy solo `api.anthropic.com`) e imagen Alpine del proxy fijada. Decidir si se muda a `policies/` o a `infra/versions.toml` |
| D9 | `policies/hooks/` (schemas de hooks genéricos) | No existe; los tests usan `crates/ingress/fixtures/hooks/` | Mientras no haya un schema aprobado, todo hook genérico responde 422. Definir qué fuentes genéricas se aceptan y sus schemas |
| D10 | `policies/approvers.toml` (quién aprueba desde Slack) | No existe; si falta, nadie aprueba desde Slack | Lista `[[approvers]]` con `slack_team_id`, `slack_user_id` y `human`. Imprescindible antes de E7-S2/E6-S3 |
| D11 | `infra/versions.toml`: sección `[model-deprecations]` (E5-S5) | No existe; sin ella el chequeo de retiro emite `model.retirement_check_failed` (`not_configured`) | Agregar `url = "https://platform.claude.com/docs/en/about-claude/model-deprecations.md"` y `format = "anthropic-model-status-md-v1"`. **Urgente:** Claude Haiku 4.5 se retira desde el 2026-10-15 |

## Decisiones de diseño

| # | Decisión | Opciones | Recomendación |
|---|---|---|---|
| H3 | **Primera corrida real con la suscripción** | (a) host con `HOME` aislado, ya implementado; (b) sandbox Docker (E3-S1, en curso) | Esperar a E3-S1 si cierra pronto; si no, (a) sobre un repo descartable con `AK_MAX_RUNS_PER_DAY=1`. Pasos en `docs/status/2026-10-06-resumen.md` |
| D1 | **Terraform** | Filtro RTK sin `tail_lines`; Terraform 1.5.7 (MPL) vs OpenTofu; variantes `-chdir`/`show` sin filtro | **Diferido por el usuario al final**. Seguir con 1.5.7 hasta E3-S3 |
| H4 | **Criterios reformulados por los agentes** | E0-S3 (propiedad de proptest), E6 (timeout → `expired`), E1-S2/E2-S1 (eventos propios), E6-S3 (keys solo desde el rol operador) | Ratificar o corregir; están en `docs/BACKLOG.md` |
| H5 | **Riesgos aceptados hasta E3** | El agente corre con el mismo uid: puede vaciar su spool (asiento en 0), escribir un pgid falso o leer fuera de su directorio. Además, en `AK_SANDBOX=host` (el modo por defecto) llega al Postgres en `127.0.0.1:5433`, con contraseñas de dev triviales (verificado el 2026-10-08, ADR-0034 §8; en `docker` no llega) | Aceptar solo con repos descartables hasta que E3-S1 esté en main |
| H6 | **Configuración de GitHub para el ingress** | Secreto del webhook, `AK_GITHUB_SELF_LOGINS` / `AK_GITHUB_SELF_APP_IDS` (identidad del propio agente) | Necesario para recibir webhooks reales; sin identidad propia configurada, el server no arranca con el secreto puesto. Requiere también remoto o una GitHub App |
| H7 | **Roles humanos en la base: uno o dos** | `agentkernel_admin` (API keys, rama E9-S2) y `agentkernel_operator` (presupuestos y breaker, rama E5-S2/E5-S3) | Recomiendo mantenerlos separados (separación de funciones: quien emite credenciales no toca límites de gasto). El control de permisos no dejó a un agente unificarlos sin una instrucción tuya. Ojo: la rama de Slack le dio también a `agentkernel_admin` la escritura de `channel_allowlist` (qué canales puede usar cada tenant), así que el rol ya no es solo para keys. La rama E12-S4 (hooks salientes, en QA) también le da a admin el registro de suscripciones salientes (`akctl hooks add|disable`). Decidir si admin pasa a ser "el rol de configuración humana" (keys, canales, hooks) y operator el de "operación de gasto" (presupuestos, breaker, objetivos) |
| H8 | **GitHub App: instalaciones permitidas** | Hoy el ingress acepta cualquier instalación que firme con el secreto | Antes de usar una GitHub App pública, configurar una lista de instalaciones o repos permitidos (riesgo D1 de QA de E1-S2) |
| H9 | **Configurar Slack de verdad** (E7-S1/E7-S3, en QA) | App con Socket Mode e Interactivity, app token `xapp-` con `connections:write`, bot `xoxb-` con `chat:write`, bot invitado al canal, key `read,operate` (nunca `approve`) | Variables: `AK_SLACK_APP_TOKEN`, `AK_SLACK_BOT_TOKEN`, `AK_API_KEY`, `AK_API_URL`, `AK_SLACK_CHANNEL`, `AK_SLACK_CURSOR_FILE`. Revisar las dependencias nuevas (reqwest 0.13 con rustls, tokio-tungstenite 0.30) |
| H10 | **Hooks salientes reales** (E12-S4, en QA) | Secretos de firma por suscripción en `AK_OUTHOOK_SECRET_<NOMBRE>`, solo https, IPs privadas bloqueadas salvo `AK_HOOKS_ALLOW_CIDRS` | Definir qué sistemas externos reciben eventos y con qué secretos |
| H14 | **Verificar a mano el seccomp del sandbox (E3-S7)** | El perfil `infra/sandbox/seccomp.json` niega `ptrace`, `process_vm_readv/writev` y `pidfd_getfd`, pero falta el test negativo: un filtro de seguridad impidió que un agente lo escribiera | Comprobar en un contenedor de corrida que esas syscalls dan EPERM (p. ej., `grep Seccomp /proc/self/status` y un `strace` o un `ptrace` sobre sí mismo), o aceptar el perfil sin test. Regenerar el perfil al actualizar Docker (pasos en ADR-0029) |
| H15 | **El token de la suscripción es legible dentro del sandbox** (QA de E3-S6, 2026-10-16) | La CLI recibe `CLAUDE_CODE_OAUTH_TOKEN` en su entorno, así que un `Read /proc/self/environ` (o `cat` desde Bash) podría llevar el token al contexto del modelo y a la traza. La guarda de lecturas no filtra secretos (invariante 5) | Decidir entre: denegar `/proc/*/environ` en el PEP (E6-S5) y redactar el token en las trazas (barato, recomendado ya), o pasar el token por un archivo que la CLI lea y borre al arrancar. Además, ADR-0046 debería decir que la guarda de lecturas grandes empuja a leer por tramos pero no es una barrera (`cat`, `Grep` en modo content y extensiones exentas por nombre la esquivan) |
| H11 | **Umbrales de cuota (ADR-0033, E4-S6)** | Por defecto 5 h: aviso 80%, reserva 95%, diferir si el reset está a ≤ 15 min; semanal: 70% / 90%. Se sobrescriben en `policies/quota.toml` (protegido) | Arrancar con los valores por defecto y ajustarlos con datos de la primera semana real. Configurar Telegram cuando llegue E7-S6: bot de @BotFather, `AK_TELEGRAM_BOT_TOKEN`, `AK_TELEGRAM_CHAT_IDS` y una key solo `read` |
| H12 | **Salida `needs_human` (ADR-0034 §4)** | El agente puede terminar con `AK-NEEDS-HUMAN: <pregunta>` → issue `blocked` con la pregunta y aviso en tiempo real; no es aprobación ni toca R3, y se mide como costo de autonomía. Toca el espíritu del invariante 6 | Ratificar. Hasta que lo ratifiques, va detrás de `[agent] allow_needs_human` (apagado por defecto) |
| H13 | **Failover crítico a la API (ADR-0035 §4, E4-S7)** | Apagado por defecto, como pediste. Para encenderlo: `[failover] critical_to_api = true` y `max_runs_per_hold` en `policies/quota.toml` (PR), un perfil API por rol y presupuesto en E5-S2 | Nada que hacer hasta querer encenderlo. **Ojo, rama E5-S3:** hoy cuenta los rechazos por cuota como fallas del breaker; se corrige antes del merge (ADR-0035 §2) |

## Resueltos

- ~~Definición de "issue entregado"~~ (2026-10-05): PR mergeado, CI verde y sin revert en 48 h.
- ~~Tabla de precios del baseline~~ (2026-10-05): congelada en `evals/baseline/prices.toml`.
- ~~Issue vs Job en la máquina de estados~~ (2026-10-05): ADR-0014.
- ~~Remoto git~~ (2026-10-05): solo local por ahora.
