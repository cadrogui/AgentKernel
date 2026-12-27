//! Tests de T-30: `Case.repo`, propagación a `IssueRequest` (`subject.repo`),
//! perfiles reales `evals/profiles/limceron-*.toml` y regla de no publicar en evals
//! (sin Postgres, Docker ni red).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ak_domain::Subject;
use ak_evals::case::parse_case;
use ak_evals::runner::{claude_bin, issue_request_for_case, prepare_repos_file};
use ak_evals::{
    CaseSet, ClaudeKind, DEFAULT_SET, EvalError, HarnessEnv, Profile, load_eval_repos_file,
    parse_eval_repos_toml,
};
use ak_worker::WorkerConfig;

const EXPECTED_LIMCERON_PROFILES: [&str; 6] = [
    "limceron-base",
    "limceron-deferred-tools",
    "limceron-memory",
    "limceron-router",
    "limceron-skills",
    "limceron-world",
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("raíz del repo")
}

fn harness_env(repo_root: PathBuf, scratch: PathBuf) -> HarnessEnv {
    HarnessEnv {
        repo_root,
        scratch,
        agent_path: std::env::var("PATH").unwrap_or_default(),
        real_claude_bin: Some(PathBuf::from("/usr/local/bin/claude")),
        allow_real_model: false,
        sandbox_test_image: None,
        real_agent_env: Vec::new(),
    }
}

#[test]
fn case_with_repo_loads_and_propagates_to_issue_request_and_subject() {
    let dir = tempfile::tempdir().unwrap();
    let set_toml = r#"
name = "test-repo-set"
version = 1
description = "Set de prueba con repo"

[provenance]
source = "test T-30"
author = "test"
license = "CC0-1.0"
"#;
    let case_toml = r#"
id = "lim-001"
role = "dev"
repo = "limceron-lang/limceron"
title = "Corregir build con gcc 14"
body = "Reproducir y corregir los warnings promovidos a error."
verify_cmd = "make test"

[provenance]
source = "test T-30"
author = "test"
license = "CC0-1.0"
"#;
    std::fs::write(dir.path().join("_set.toml"), set_toml).unwrap();
    std::fs::write(dir.path().join("lim-001.toml"), case_toml).unwrap();

    let set = CaseSet::load(dir.path()).expect("el set con repo debe cargar");
    assert_eq!(set.cases.len(), 1);
    let case = &set.cases[0];
    assert_eq!(case.repo.as_deref(), Some("limceron-lang/limceron"));

    let request = issue_request_for_case(case);
    assert_eq!(request.repo.as_deref(), Some("limceron-lang/limceron"));
    assert_eq!(request.verify_cmd.as_deref(), Some("make test"));
    assert_eq!(request.role, "dev");
    assert_eq!(request.channel, "evals");
    assert_eq!(request.requested_by, "ak-evals:lim-001");

    // `ak_store::issues::request` asienta `Subject { repo: request.repo.clone(), .. }`
    // en el evento `issue.requested` que origina el issue.
    let subject = Subject {
        repo: request.repo.clone(),
        ..Subject::default()
    };
    assert_eq!(subject.repo.as_deref(), Some("limceron-lang/limceron"));
}

#[test]
fn case_rejects_invalid_repo_traversal_spaces_and_empty() {
    let base = r#"
id = "caso-bad-repo"
role = "dev"
repo = "REPLACE_ME"
title = "Título"
body = "Cuerpo"
verify_cmd = "true"

[provenance]
source = "test T-30"
author = "test"
license = "CC0-1.0"
"#;
    for bad in [
        "",
        "   ",
        "limceron",
        "limceron-lang/lim ceron",
        "../limceron",
        "limceron-lang/..",
        "limceron-lang/a..b",
        "./limceron",
        "/etc/passwd",
        "limceron-lang/sub/repo",
        "-limceron/repo",
        "limceron/.git",
        "limceron/repo\n# inject",
    ] {
        let text = base.replace("\"REPLACE_ME\"", &format!("{bad:?}"));
        let err = parse_case(Path::new("caso-bad-repo.toml"), &text)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("`repo`"),
            "repo inválido {bad:?} debía fallar por `repo`, dio: {err}"
        );
    }
}

#[test]
fn all_limceron_profiles_validate_and_never_allow_publish() {
    let root = repo_root();
    let profiles_dir = root.join("evals/profiles");

    // Descubrir todos los `limceron-*.toml` en disco y confirmar la lista exacta.
    let mut found: Vec<String> = std::fs::read_dir(&profiles_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.strip_prefix("limceron-")
                .and_then(|_| name.strip_suffix(".toml"))
                .map(str::to_owned)
        })
        .collect();
    found.sort();
    assert_eq!(found, EXPECTED_LIMCERON_PROFILES);

    let scratch = tempfile::tempdir().unwrap();
    let env = harness_env(root.clone(), scratch.path().to_path_buf());

    for name in EXPECTED_LIMCERON_PROFILES {
        let profile =
            Profile::load(&root, name).unwrap_or_else(|e| panic!("perfil {name} debe cargar: {e}"));
        assert_eq!(profile.name, name);
        assert_eq!(profile.claude, ClaudeKind::Cli, "{name}: debe usar cli");
        assert_eq!(profile.sandbox(), "docker", "{name}: debe usar docker");
        assert_eq!(
            profile.set,
            Path::new("evals/issues-limceron"),
            "{name}: debe apuntar a evals/issues-limceron"
        );
        assert_eq!(
            profile.repos_file.as_deref(),
            Some(Path::new("evals/repos/limceron.toml")),
            "{name}: debe apuntar a evals/repos/limceron.toml"
        );

        // Sin AK_EVALS_ALLOW_REAL_MODEL=1 nunca habilita la CLI real.
        assert!(
            matches!(
                claude_bin(&profile, &env),
                Err(EvalError::RealModelNotAllowed)
            ),
            "{name}: no debe habilitar CLI real sin AK_EVALS_ALLOW_REAL_MODEL=1"
        );

        // El set al que apunta existe y carga los 30 casos.
        let set = CaseSet::load(&profile.set_dir(&root))
            .unwrap_or_else(|e| panic!("{name}: el set debe cargar: {e}"));
        assert_eq!(set.cases.len(), 30, "{name}: 30 casos en issues-limceron");

        // El registro de repos del perfil existe, incluye limceron y NO tiene publish_credential.
        let registry = profile
            .load_repos(&root)
            .unwrap_or_else(|e| panic!("{name}: repos_file debe validar: {e}"))
            .expect("limceron-* declara repos_file");
        let entry = registry
            .get("limceron-lang/limceron")
            .expect("evals/repos/limceron.toml debe declarar limceron-lang/limceron");
        assert_eq!(
            entry.publish_credential, None,
            "{name}: ningún repo de evals puede tener publish_credential"
        );
        assert!(
            registry.iter().all(|r| r.publish_credential.is_none()),
            "{name}: todas las entradas deben estar sin publish_credential"
        );

        // `prepare_repos_file` devuelve el archivo validado y `WorkerConfig` lo carga sin
        // ninguna credencial de publicación (imposible disparar push ni PR).
        let prepared = prepare_repos_file(&profile, &set, &env)
            .unwrap_or_else(|e| panic!("{name}: prepare_repos_file falló: {e}"));
        let mut vars = BTreeMap::new();
        vars.insert("AK_CLAUDE_BIN".into(), "/usr/local/bin/claude".into());
        vars.insert(
            "AK_ROLES_DIR".into(),
            root.join(&profile.roles_dir).display().to_string(),
        );
        vars.insert(
            "AK_WORKSPACES_DIR".into(),
            scratch.path().join("ws").display().to_string(),
        );
        vars.insert(
            "AK_TRACES_DIR".into(),
            scratch.path().join("tr").display().to_string(),
        );
        vars.insert(
            "AK_PRICES_FILE".into(),
            root.join("evals/baseline/prices.toml")
                .display()
                .to_string(),
        );
        vars.insert("AK_PRICE_VERSION".into(), "evals-test".into());
        vars.insert(
            "AK_ROUTING_FILE".into(),
            root.join("policies/routing.toml").display().to_string(),
        );
        vars.insert(
            "AK_POLICIES_DIR".into(),
            root.join("policies").display().to_string(),
        );
        vars.insert("AK_REPOS_FILE".into(), prepared.display().to_string());
        vars.insert(
            "AK_REPOS_DIR".into(),
            scratch.path().join("repos").display().to_string(),
        );
        vars.insert("AK_ENV".into(), "dev".into());
        vars.insert("AK_WORKER_ID".into(), format!("evals-test-{name}"));
        for (k, v) in &profile.flags {
            let value = if k == "AK_MODEL_ROUTING_FILE" {
                root.join(v).display().to_string()
            } else {
                v.clone()
            };
            vars.insert(k.clone(), value);
        }
        let cfg = WorkerConfig::from_lookup(|k| vars.get(k).cloned())
            .unwrap_or_else(|e| panic!("{name}: WorkerConfig inválido: {e}"));
        assert!(
            cfg.repos.iter().all(|r| r.publish_credential.is_none()),
            "{name}: WorkerConfig no puede tener publish_credential en evals"
        );
        assert!(
            cfg.repos.get("limceron-lang/limceron").is_some(),
            "{name}: WorkerConfig debe conocer limceron-lang/limceron"
        );
    }

    // Confirmación específica de la palanca 5: `limceron-router` usa `AK_MODEL_ROUTING_FILE`.
    let router = Profile::load(&root, "limceron-router").unwrap();
    assert!(
        router.flags.contains_key("AK_MODEL_ROUTING_FILE"),
        "limceron-router debe declarar AK_MODEL_ROUTING_FILE"
    );
}

#[test]
fn eval_repos_file_with_publish_credential_is_rejected_everywhere() {
    let dir = tempfile::tempdir().unwrap();
    let bad_repos = dir.path().join("bad-repos.toml");
    let text = r#"
[repos."limceron-lang/limceron"]
origin = "https://github.com/limceron-lang/limceron.git"
default_branch = "main"
publish_credential = "limceron-push"
"#;
    std::fs::write(&bad_repos, text).unwrap();

    // 1. Validación en memoria.
    let err = parse_eval_repos_toml(&bad_repos, text)
        .unwrap_err()
        .to_string();
    assert!(err.contains("publish_credential"), "{err}");

    // 2. Validación desde disco.
    let err = load_eval_repos_file(&bad_repos).unwrap_err().to_string();
    assert!(err.contains("publish_credential"), "{err}");

    // 3. Validación desde `Profile::load_repos` y `prepare_repos_file`.
    let profile_text = r#"
name = "p-bad"
description = "perfil con publish_credential"
claude = "fake"
seed = 1
roles_dir = "roles"
set = "evals/issues"
repos_file = "bad-repos.toml"

[flags]
AK_SANDBOX = "host"
"#;
    let profile = Profile::parse(Path::new("evals/profiles/p-bad.toml"), profile_text).unwrap();
    let err = profile.load_repos(dir.path()).unwrap_err().to_string();
    assert!(err.contains("publish_credential"), "{err}");

    let root = repo_root();
    let set = CaseSet::load(&root.join("evals/issues")).unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let env = harness_env(dir.path().to_path_buf(), scratch.path().to_path_buf());
    let err = prepare_repos_file(&profile, &set, &env)
        .unwrap_err()
        .to_string();
    assert!(err.contains("publish_credential"), "{err}");

    // 4. Tampoco se puede colar `AK_REPOS_FILE` por `[flags]`.
    let bypass_text = r#"
name = "p-bypass"
description = "intento de pisar AK_REPOS_FILE por flags"
claude = "fake"
seed = 1
roles_dir = "roles"

[flags]
AK_SANDBOX = "host"
AK_REPOS_FILE = "/etc/repos.toml"
"#;
    let err = Profile::parse(Path::new("evals/profiles/p-bypass.toml"), bypass_text)
        .unwrap_err()
        .to_string();
    assert!(err.contains("AK_REPOS_FILE"), "{err}");
}

#[test]
fn prepare_repos_file_rejects_unknown_case_repo_and_isolates_profiles_without_repos_file() {
    let root = repo_root();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("_set.toml"),
        "name = \"s\"\nversion = 1\ndescription = \"d\"\n[provenance]\nsource = \"t\"\nauthor = \"t\"\nlicense = \"CC0-1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("c1.toml"),
        "id = \"c1\"\nrole = \"dev\"\nrepo = \"otro/repo\"\ntitle = \"t\"\nbody = \"b\"\nverify_cmd = \"true\"\n[provenance]\nsource = \"t\"\nauthor = \"t\"\nlicense = \"CC0-1.0\"\n",
    )
    .unwrap();
    let set = CaseSet::load(dir.path()).unwrap();

    let limceron = Profile::load(&root, "limceron-base").unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let env = harness_env(root.clone(), scratch.path().to_path_buf());
    let err = prepare_repos_file(&limceron, &set, &env)
        .unwrap_err()
        .to_string();
    assert!(err.contains("otro/repo"), "{err}");

    // Sin `repos_file` (como `fake-host`), genera un registro vacío aislado en `scratch`.
    let fake_host = Profile::load(&root, "fake-host").unwrap();
    let fake_set = CaseSet::load(&fake_host.set_dir(&root)).unwrap();
    let empty_path = prepare_repos_file(&fake_host, &fake_set, &env).unwrap();
    assert!(empty_path.starts_with(scratch.path()));
    let empty_reg = load_eval_repos_file(&empty_path).unwrap();
    assert_eq!(empty_reg.iter().count(), 0);
}

#[test]
fn fake_host_and_fake_docker_still_load_unchanged() {
    let root = repo_root();
    for (name, expected_sandbox) in [("fake-host", "host"), ("fake-docker", "docker")] {
        let profile = Profile::load(&root, name)
            .unwrap_or_else(|e| panic!("{name} debe seguir cargando sin cambios: {e}"));
        assert_eq!(profile.claude, ClaudeKind::Fake);
        assert_eq!(profile.sandbox(), expected_sandbox);
        assert_eq!(profile.set, Path::new(DEFAULT_SET));
        assert_eq!(profile.repos_file, None);
        assert!(profile.load_repos(&root).unwrap().is_none());
        let set = CaseSet::load(&profile.set_dir(&root)).unwrap();
        assert!(set.cases.len() >= 3);
    }
}
