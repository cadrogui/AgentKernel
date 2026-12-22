#![forbid(unsafe_code)]
//! Tests de las operaciones de PR en [`GithubForge`] (T-17b, ADR-0074 §5.4) contra una forja
//! falsa local (axum): búsqueda por rama (0, 1 y 2 PR abiertos, filtrado de cerrados/forks),
//! creación, errores 401/403/404/422/5xx/429/3xx, respuesta demasiado grande y no filtración
//! del token en errores. Nunca sale a la red ni a GitHub real.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ak_verifiers::forge::{ForgeCallError, GithubForge, api_host_matches_origin};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use serde::Deserialize;
use serde_json::{Value, json};

const TOKEN: &str = "ghs_TokenFalsoForjaPr0123456789abcdef";

#[derive(Default)]
struct MockState {
    get_status: u16,
    get_headers: Vec<(String, String)>,
    get_body: Option<Vec<u8>>,
    get_prs: Vec<Value>,
    post_status: u16,
    post_headers: Vec<(String, String)>,
    post_body: Option<Vec<u8>>,
    post_pr: Option<Value>,
    last_auth: Option<String>,
    last_head_query: Option<String>,
    last_base_query: Option<String>,
    last_post_payload: Option<Value>,
}

type Shared = Arc<Mutex<MockState>>;

#[derive(Deserialize)]
struct ListQuery {
    head: Option<String>,
    base: Option<String>,
}

async fn start_mock(state: Shared) -> String {
    async fn list_pulls(
        State(s): State<Shared>,
        headers: HeaderMap,
        Query(q): Query<ListQuery>,
    ) -> axum::response::Response {
        let mut st = s.lock().unwrap();
        st.last_auth = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        st.last_head_query = q.head;
        st.last_base_query = q.base;
        let status = if st.get_status == 0 {
            200
        } else {
            st.get_status
        };
        let extra_headers = st.get_headers.clone();
        let mut resp = if let Some(raw) = st.get_body.clone() {
            (StatusCode::from_u16(status).unwrap(), raw).into_response()
        } else if (300..400).contains(&status) {
            (
                StatusCode::from_u16(status).unwrap(),
                [(header::LOCATION, "https://evil.example/steal")],
                "",
            )
                .into_response()
        } else if status == 200 {
            (StatusCode::OK, axum::Json(Value::Array(st.get_prs.clone()))).into_response()
        } else {
            (
                StatusCode::from_u16(status).unwrap(),
                axum::Json(json!({ "message": format!("falla {status} con {TOKEN}") })),
            )
                .into_response()
        };
        for (k, v) in extra_headers {
            resp.headers_mut().insert(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(&v).unwrap(),
            );
        }
        resp
    }

    async fn create_pull(
        State(s): State<Shared>,
        headers: HeaderMap,
        axum::Json(body): axum::Json<Value>,
    ) -> axum::response::Response {
        let mut st = s.lock().unwrap();
        st.last_auth = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        st.last_post_payload = Some(body);
        let status = if st.post_status == 0 {
            201
        } else {
            st.post_status
        };
        let extra_headers = st.post_headers.clone();
        let mut resp = if let Some(raw) = st.post_body.clone() {
            (StatusCode::from_u16(status).unwrap(), raw).into_response()
        } else if (300..400).contains(&status) {
            (
                StatusCode::from_u16(status).unwrap(),
                [(header::LOCATION, "https://evil.example/steal")],
                "",
            )
                .into_response()
        } else if (200..300).contains(&status) {
            let pr = st.post_pr.clone().unwrap_or_else(|| {
                json!({
                    "number": 7,
                    "state": "open",
                    "head": {
                        "ref": "ak/issue-1",
                        "sha": "0123456789abcdef0123456789abcdef01234567",
                        "repo": { "full_name": "acme/api" }
                    },
                    "base": { "ref": "main", "sha": "fedcba9876543210fedcba9876543210fedcba98" }
                })
            });
            (StatusCode::from_u16(status).unwrap(), axum::Json(pr)).into_response()
        } else {
            (
                StatusCode::from_u16(status).unwrap(),
                axum::Json(json!({ "message": format!("rechazado {status} {TOKEN}") })),
            )
                .into_response()
        };
        for (k, v) in extra_headers {
            resp.headers_mut().insert(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(&v).unwrap(),
            );
        }
        resp
    }

    let app = axum::Router::new()
        .route("/repos/{o}/{r}/pulls", get(list_pulls).post(create_pull))
        .route("/repos/{o}/{r}/commits/{sha}/pulls", get(list_pulls))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

fn pr_entry(number: u64, state: &str, head_ref: &str, base_ref: &str, head_repo: &str) -> Value {
    json!({
        "number": number,
        "state": state,
        "head": {
            "ref": head_ref,
            "sha": "0123456789abcdef0123456789abcdef01234567",
            "repo": { "full_name": head_repo }
        },
        "base": {
            "ref": base_ref,
            "sha": "fedcba9876543210fedcba9876543210fedcba98"
        }
    })
}

#[tokio::test]
async fn open_prs_for_branch_handles_zero_one_two_and_filters_unrelated() {
    let state = Arc::new(Mutex::new(MockState::default()));
    let url = start_mock(Arc::clone(&state)).await;
    let forge = GithubForge::new(&url).unwrap();

    // 0 PRs abiertos.
    let empty = forge
        .open_prs_for_branch("acme/api", "ak/issue-1", "main", TOKEN)
        .await
        .unwrap();
    assert!(empty.is_empty());
    {
        let st = state.lock().unwrap();
        assert_eq!(st.last_auth.as_deref(), Some(&*format!("Bearer {TOKEN}")));
        assert_eq!(st.last_head_query.as_deref(), Some("acme:ak/issue-1"));
        assert_eq!(st.last_base_query.as_deref(), Some("main"));
    }

    // 1 PR abierto coincidente + ruido (cerrado, otra base, fork ajeno) → devuelve solo el 1.
    state.lock().unwrap().get_prs = vec![
        pr_entry(11, "open", "ak/issue-1", "main", "acme/api"),
        pr_entry(12, "closed", "ak/issue-1", "main", "acme/api"),
        pr_entry(13, "open", "ak/issue-1", "develop", "acme/api"),
        pr_entry(14, "open", "ak/issue-1", "main", "atacante/api"),
    ];
    let one = forge
        .open_prs_for_branch("acme/api", "ak/issue-1", "main", TOKEN)
        .await
        .unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].number, 11);

    // 2 PRs abiertos coincidentes → devuelve ambos.
    state.lock().unwrap().get_prs = vec![
        pr_entry(21, "open", "ak/issue-1", "main", "acme/api"),
        pr_entry(22, "open", "ak/issue-1", "main", "acme/api"),
    ];
    let two = forge
        .open_prs_for_branch("acme/api", "ak/issue-1", "main", TOKEN)
        .await
        .unwrap();
    assert_eq!(two.len(), 2);
}

#[tokio::test]
async fn create_pr_sends_payload_and_token_in_header_only() {
    let state = Arc::new(Mutex::new(MockState::default()));
    let url = start_mock(Arc::clone(&state)).await;
    let forge = GithubForge::new(&url).unwrap();

    let created = forge
        .create_pr(
            "acme/api",
            "ak/issue-1",
            "main",
            "Arreglar parser",
            "Plantilla fija",
            TOKEN,
        )
        .await
        .unwrap();
    assert_eq!(created.number, 7);

    let st = state.lock().unwrap();
    assert_eq!(st.last_auth.as_deref(), Some(&*format!("Bearer {TOKEN}")));
    let payload = st.last_post_payload.as_ref().unwrap();
    assert_eq!(payload["head"], "ak/issue-1");
    assert_eq!(payload["base"], "main");
    assert_eq!(payload["title"], "Arreglar parser");
    assert_eq!(payload["body"], "Plantilla fija");
}

#[tokio::test]
async fn error_statuses_and_oversized_body_never_leak_token_or_url() {
    let state = Arc::new(Mutex::new(MockState::default()));
    let url = start_mock(Arc::clone(&state)).await;
    let forge = GithubForge::new(&url).unwrap();

    let cases: &[(u16, Option<&[u8]>, ForgeCallError)] = &[
        (401, None, ForgeCallError::Unauthorized),
        (403, None, ForgeCallError::Forbidden),
        (404, None, ForgeCallError::NotFound),
        (
            422,
            Some(
                br#"{"message":"Validation Failed","errors":[{"message":"A pull request already exists for acme:ak/issue-1"}]}"#,
            ),
            ForgeCallError::AlreadyExists,
        ),
        (
            422,
            Some(br#"{"message":"Validation Failed","errors":[{"message":"No commits between main and head"}]}"#),
            ForgeCallError::Rejected { status: 422 },
        ),
        (429, None, ForgeCallError::RateLimited),
        (500, None, ForgeCallError::ServerError { status: 500 }),
        (503, None, ForgeCallError::ServerError { status: 503 }),
        (302, None, ForgeCallError::Redirect { status: 302 }),
    ];

    for (status, body, expected) in cases {
        {
            let mut st = state.lock().unwrap();
            st.post_status = *status;
            st.post_body = body.map(|b| b.to_vec());
        }
        let err = forge
            .create_pr("acme/api", "ak/issue-1", "main", "Título", "Cuerpo", TOKEN)
            .await
            .unwrap_err();
        assert_eq!(&err, expected, "status {status}");
        let display = err.to_string();
        let debug = format!("{err:?}");
        assert!(!display.contains(TOKEN), "token en Display: {display}");
        assert!(!debug.contains(TOKEN), "token en Debug: {debug}");
        assert!(!display.contains(&url), "url en Display: {display}");
    }

    // Respuesta demasiado grande (> 2 MiB) → ResponseTooLarge.
    {
        let mut st = state.lock().unwrap();
        st.get_status = 200;
        st.get_body = Some(vec![b' '; 2 * 1024 * 1024 + 16]);
    }
    let err = forge
        .open_prs_for_branch("acme/api", "ak/issue-1", "main", TOKEN)
        .await
        .unwrap_err();
    assert_eq!(err, ForgeCallError::ResponseTooLarge);
    assert!(!err.to_string().contains(TOKEN));
}

/// H1: `GithubForge::new` rechaza `http://` remoto, `?`, `#`, `@`, espacios y controles; acepta
/// `https://` y `http://` hacia loopback (`127.0.0.1`, `localhost`, `[::1]`).
#[test]
fn base_url_validation_enforces_tls_or_loopback_and_rejects_query_fragment_userinfo() {
    for valid in [
        "https://api.github.com",
        "https://ghe.example.com/api/v3",
        "https://ghe.example.com:8443/api/v3/",
        "http://127.0.0.1:8080",
        "http://localhost:8080/api",
        "http://LOCALHOST:8080",
        "http://[::1]:8080",
    ] {
        assert!(
            GithubForge::new(valid).is_ok(),
            "debería aceptar URL válida: {valid}"
        );
    }

    for invalid in [
        "",
        "http://api.github.com",
        "http://192.168.1.1:8080",
        "http://127.0.0.1.evil.example:8080",
        "https://user:pass@api.github.com",
        "https://api.github.com?foo=bar",
        "https://api.github.com#frag",
        "https://api.github.com/api v3",
        "https://api.github.com/\x00",
        "ftp://api.github.com",
        "https://",
        "http://",
    ] {
        assert!(
            GithubForge::new(invalid).is_err(),
            "debería rechazar URL inválida: {invalid:?}"
        );
    }
}

/// H1: `GithubForge` se construye con `.no_proxy()` e ignora `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`
/// del entorno (se prueba en un subproceso propio sin tocar el entorno del proceso de test).
#[tokio::test]
async fn forge_client_ignores_environment_proxy() {
    if let Ok(target) = std::env::var("AK_TEST_FORGE_NO_PROXY_TARGET") {
        let forge = GithubForge::new(&target).unwrap();
        let prs = forge
            .open_prs_for_branch("acme/api", "ak/issue-1", "main", TOKEN)
            .await
            .unwrap();
        assert!(prs.is_empty());
        return;
    }

    let state = Arc::new(Mutex::new(MockState::default()));
    let forge_url = start_mock(Arc::clone(&state)).await;

    // Proxy falso local que cuenta cualquier conexión entrante y devuelve 502.
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_hits_srv = Arc::clone(&proxy_hits);
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        while let Ok((_stream, _)) = proxy_listener.accept().await {
            proxy_hits_srv.fetch_add(1, Ordering::SeqCst);
        }
    });
    let proxy_url = format!("http://{proxy_addr}");

    let exe = std::env::current_exe().unwrap();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(exe)
            .args(["--exact", "forge_client_ignores_environment_proxy"])
            .env("AK_TEST_FORGE_NO_PROXY_TARGET", &forge_url)
            .env("HTTP_PROXY", &proxy_url)
            .env("HTTPS_PROXY", &proxy_url)
            .env("ALL_PROXY", &proxy_url)
            .env("http_proxy", &proxy_url)
            .env("https_proxy", &proxy_url)
            .env("all_proxy", &proxy_url)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    proxy_task.abort();

    assert!(
        output.status.success(),
        "subproceso falló:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        0,
        "GithubForge no debe usar HTTP_PROXY/HTTPS_PROXY/ALL_PROXY del entorno"
    );
    assert_eq!(
        state.lock().unwrap().last_auth.as_deref(),
        Some(&*format!("Bearer {TOKEN}"))
    );
}

/// H2: correspondencia entre el host de la API y el origen `https://` del repositorio.
#[test]
fn forge_host_matching_accepts_loopback_same_host_and_api_prefix_only() {
    // 1. Loopback siempre corresponde (forja local de desarrollo/tests).
    assert!(api_host_matches_origin(
        "127.0.0.1",
        "https://gitlab.example.com/acme/api.git"
    ));
    assert!(api_host_matches_origin(
        "localhost",
        "https://github.com/acme/api.git"
    ));
    assert!(api_host_matches_origin(
        "[::1]",
        "https://ghe.internal/acme/api.git"
    ));

    // 2. Mismo host (GitHub Enterprise Server).
    assert!(api_host_matches_origin(
        "ghe.example.com",
        "https://GHE.EXAMPLE.COM:8443/acme/api.git"
    ));

    // 3. `api.` + host del origen.
    assert!(api_host_matches_origin(
        "api.github.com",
        "https://github.com/acme/api.git"
    ));
    assert!(api_host_matches_origin(
        "api.ghe.example.com",
        "https://ghe.example.com/acme/api.git"
    ));

    // Rechazos: otra forja, prefijo engañoso o subdominio ajeno.
    assert!(!api_host_matches_origin(
        "api.github.com",
        "https://gitlab.com/acme/api.git"
    ));
    assert!(!api_host_matches_origin(
        "api.github.com",
        "https://evilgithub.com/acme/api.git"
    ));
    assert!(!api_host_matches_origin(
        "api.github.com.evil.com",
        "https://github.com/acme/api.git"
    ));
    assert!(!api_host_matches_origin(
        "github.com",
        "https://api.github.com/acme/api.git"
    ));
}

/// H3: `open_prs_for_branch` ignora PRs sin `head.repo` (fork borrado) o de otro repo, y tanto
/// búsqueda como creación rechazan números fuera de `1..=i64::MAX` y `head.repo` ajeno.
#[tokio::test]
async fn head_repo_required_and_pr_number_must_fit_positive_i64() {
    let state = Arc::new(Mutex::new(MockState::default()));
    let url = start_mock(Arc::clone(&state)).await;
    let forge = GithubForge::new(&url).unwrap();

    // PR con `head.repo = null` y PR sin clave `head.repo` no se adoptan.
    state.lock().unwrap().get_prs = vec![
        json!({
            "number": 31,
            "state": "open",
            "head": { "ref": "ak/issue-1", "sha": "0123456789abcdef0123456789abcdef01234567", "repo": null },
            "base": { "ref": "main", "sha": "fedcba9876543210fedcba9876543210fedcba98" }
        }),
        json!({
            "number": 32,
            "state": "open",
            "head": { "ref": "ak/issue-1", "sha": "0123456789abcdef0123456789abcdef01234567" },
            "base": { "ref": "main", "sha": "fedcba9876543210fedcba9876543210fedcba98" }
        }),
        pr_entry(33, "open", "ak/issue-1", "main", "otro/api"),
    ];
    let found = forge
        .open_prs_for_branch("acme/api", "ak/issue-1", "main", TOKEN)
        .await
        .unwrap();
    assert!(found.is_empty());

    // Número fuera de rango (`i64::MAX as u64 + 1` y `0`) en búsqueda → InvalidResponse.
    let overflow = (i64::MAX as u64) + 1;
    for bad_num in [0u64, overflow] {
        state.lock().unwrap().get_prs =
            vec![pr_entry(bad_num, "open", "ak/issue-1", "main", "acme/api")];
        let err = forge
            .open_prs_for_branch("acme/api", "ak/issue-1", "main", TOKEN)
            .await
            .unwrap_err();
        assert_eq!(err, ForgeCallError::InvalidResponse, "num {bad_num}");
    }

    // `create_pr` con número fuera de rango → InvalidResponse.
    for bad_num in [0u64, overflow] {
        state.lock().unwrap().post_pr =
            Some(pr_entry(bad_num, "open", "ak/issue-1", "main", "acme/api"));
        let err = forge
            .create_pr("acme/api", "ak/issue-1", "main", "T", "B", TOKEN)
            .await
            .unwrap_err();
        assert_eq!(err, ForgeCallError::InvalidResponse, "create num {bad_num}");
    }

    // `create_pr` con `head.repo` de otro repo → InvalidResponse.
    state.lock().unwrap().post_pr = Some(pr_entry(44, "open", "ak/issue-1", "main", "otro/api"));
    let err = forge
        .create_pr("acme/api", "ak/issue-1", "main", "T", "B", TOKEN)
        .await
        .unwrap_err();
    assert_eq!(err, ForgeCallError::InvalidResponse);
}

/// H5: un 403 con `retry-after`, `x-ratelimit-remaining: 0` o mensaje de rate limit se clasifica
/// como `RateLimited` (pasajero); cualquier otro 403 sigue siendo `Forbidden` (permanente).
#[tokio::test]
async fn forbidden_403_rate_limit_signals_are_transient_others_permanent() {
    let state = Arc::new(Mutex::new(MockState::default()));
    let url = start_mock(Arc::clone(&state)).await;
    let forge = GithubForge::new(&url).unwrap();

    // 1. Cabecera `retry-after`.
    {
        let mut st = state.lock().unwrap();
        st.post_status = 403;
        st.post_headers = vec![("retry-after".into(), "30".into())];
        st.post_body = Some(br#"{"message":"temporarily blocked"}"#.to_vec());
    }
    let err = forge
        .create_pr("acme/api", "ak/issue-1", "main", "T", "B", TOKEN)
        .await
        .unwrap_err();
    assert_eq!(err, ForgeCallError::RateLimited);
    assert!(err.is_transient());

    // 2. Cabecera `x-ratelimit-remaining: 0`.
    {
        let mut st = state.lock().unwrap();
        st.post_status = 403;
        st.post_headers = vec![("x-ratelimit-remaining".into(), "0".into())];
        st.post_body = Some(br#"{"message":"quota exceeded"}"#.to_vec());
    }
    let err = forge
        .create_pr("acme/api", "ak/issue-1", "main", "T", "B", TOKEN)
        .await
        .unwrap_err();
    assert_eq!(err, ForgeCallError::RateLimited);
    assert!(err.is_transient());

    // 3. Mensaje de límite de frecuencia en el cuerpo (límite secundario sin cabeceras).
    {
        let mut st = state.lock().unwrap();
        st.post_status = 403;
        st.post_headers.clear();
        st.post_body = Some(
            br#"{"message":"You have exceeded a secondary rate limit. Please wait a few minutes."}"#
                .to_vec(),
        );
    }
    let err = forge
        .create_pr("acme/api", "ak/issue-1", "main", "T", "B", TOKEN)
        .await
        .unwrap_err();
    assert_eq!(err, ForgeCallError::RateLimited);
    assert!(err.is_transient());

    // 4. 403 de permiso normal (cuota disponible y mensaje de permisos) → permanente.
    {
        let mut st = state.lock().unwrap();
        st.post_status = 403;
        st.post_headers = vec![("x-ratelimit-remaining".into(), "4999".into())];
        st.post_body = Some(br#"{"message":"Resource not accessible by integration"}"#.to_vec());
    }
    let err = forge
        .create_pr("acme/api", "ak/issue-1", "main", "T", "B", TOKEN)
        .await
        .unwrap_err();
    assert_eq!(err, ForgeCallError::Forbidden);
    assert!(!err.is_transient());
}

/// T-18b H3: `open_prs_for_commit` acepta solo PRs abiertos cuya cabeza está en el mismo repo
/// (sin distinguir mayúsculas) y descarta PRs de forks o sin `head.repo`.
#[tokio::test]
async fn open_prs_for_commit_requires_same_head_repo() {
    let state = Arc::new(Mutex::new(MockState::default()));
    let url = start_mock(Arc::clone(&state)).await;
    let forge = GithubForge::new(&url).unwrap();
    let sha = "0123456789abcdef0123456789abcdef01234567";

    state.lock().unwrap().get_prs = vec![
        pr_entry(10, "open", "ak/issue-1", "main", "Acme/Api"),
        pr_entry(11, "open", "fork-branch", "main", "otro/api"),
        json!({
            "number": 12,
            "state": "open",
            "head": { "ref": "deleted-fork", "sha": sha, "repo": null },
            "base": { "ref": "main", "sha": "fedcba9876543210fedcba9876543210fedcba98" }
        }),
        json!({
            "number": 13,
            "state": "open",
            "head": { "ref": "missing-repo", "sha": sha },
            "base": { "ref": "main", "sha": "fedcba9876543210fedcba9876543210fedcba98" }
        }),
        pr_entry(14, "closed", "ak/issue-1", "main", "acme/api"),
    ];

    let found = forge
        .open_prs_for_commit("acme/api", sha, Some(TOKEN))
        .await
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].number, 10);
}
