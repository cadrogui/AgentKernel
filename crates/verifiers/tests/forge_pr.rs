#![forbid(unsafe_code)]
//! Tests de las operaciones de PR en [`GithubForge`] (T-17b, ADR-0074 §5.4) contra una forja
//! falsa local (axum): búsqueda por rama (0, 1 y 2 PR abiertos, filtrado de cerrados/forks),
//! creación, errores 401/403/404/422/5xx/429/3xx, respuesta demasiado grande y no filtración
//! del token en errores. Nunca sale a la red ni a GitHub real.

use std::sync::{Arc, Mutex};

use ak_verifiers::forge::{ForgeCallError, GithubForge};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use serde::Deserialize;
use serde_json::{Value, json};

const TOKEN: &str = "ghs_TokenFalsoForjaPr0123456789abcdef";

#[derive(Default)]
struct MockState {
    get_status: u16,
    get_body: Option<Vec<u8>>,
    get_prs: Vec<Value>,
    post_status: u16,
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
        if let Some(raw) = st.get_body.clone() {
            return (StatusCode::from_u16(status).unwrap(), raw).into_response();
        }
        if (300..400).contains(&status) {
            return (
                StatusCode::from_u16(status).unwrap(),
                [(header::LOCATION, "https://evil.example/steal")],
                "",
            )
                .into_response();
        }
        if status == 200 {
            (StatusCode::OK, axum::Json(Value::Array(st.get_prs.clone()))).into_response()
        } else {
            (
                StatusCode::from_u16(status).unwrap(),
                axum::Json(json!({ "message": format!("falla {status} con {TOKEN}") })),
            )
                .into_response()
        }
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
        if let Some(raw) = st.post_body.clone() {
            return (StatusCode::from_u16(status).unwrap(), raw).into_response();
        }
        if (300..400).contains(&status) {
            return (
                StatusCode::from_u16(status).unwrap(),
                [(header::LOCATION, "https://evil.example/steal")],
                "",
            )
                .into_response();
        }
        if (200..300).contains(&status) {
            let pr = st.post_pr.clone().unwrap_or_else(|| {
                json!({
                    "number": 7,
                    "state": "open",
                    "head": { "ref": "ak/issue-1", "sha": "0123456789abcdef0123456789abcdef01234567" },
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
        }
    }

    let app = axum::Router::new()
        .route("/repos/{o}/{r}/pulls", get(list_pulls).post(create_pull))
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
