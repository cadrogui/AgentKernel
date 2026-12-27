//! Tests de T-30: `Case.repo`, propagación a `IssueRequest` (`subject.repo`),
//! perfiles reales `evals/profiles/limceron-*.toml` y regla de no publicar en evals
//! (sin Postgres, Docker ni red).

use std::path::{Path, PathBuf};

use ak_domain::Subject;
use ak_domain::model_routing::{ModelRoutingTable, Tier};
use ak_evals::case::parse_case;
use ak_evals::runner::{
    FROZEN_PRICES, build_worker_vars, claude_bin, issue_request_for_case, prepare_repos_file,
};
use ak_evals::{
    CaseSet, ClaudeKind, DEFAULT_SET, EvalError, FrozenPrices, HarnessEnv, Profile,
    load_eval_repos_file, parse_eval_repos_toml,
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

    let prices = FrozenPrices::load(&root.join(FROZEN_PRICES)).unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let env_blocked = harness_env(root.clone(), scratch.path().to_path_buf());
    let mut env_allowed = harness_env(root.clone(), scratch.path().to_path_buf());
    env_allowed.allow_real_model = true;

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
                claude_bin(&profile, &env_blocked),
                Err(EvalError::RealModelNotAllowed)
            ),
            "{name}: no debe habilitar CLI real sin AK_EVALS_ALLOW_REAL_MODEL=1"
        );

        // El set al que apunta existe, carga los 30 casos y todos propagan `limceron-lang/limceron`.
        let set_dir = profile
            .set_dir(&root)
            .unwrap_or_else(|e| panic!("{name}: set_dir debe resolver dentro del repo: {e}"));
        let set =
            CaseSet::load(&set_dir).unwrap_or_else(|e| panic!("{name}: el set debe cargar: {e}"));
        assert_eq!(set.cases.len(), 30, "{name}: 30 casos en issues-limceron");
        for case in &set.cases {
            assert_eq!(
                case.repo.as_deref(),
                Some("limceron-lang/limceron"),
                "{name}: caso {} debe declarar repo = limceron-lang/limceron",
                case.id
            );
            assert_eq!(
                issue_request_for_case(case).repo.as_deref(),
                Some("limceron-lang/limceron"),
                "{name}: caso {} debe propagar repo a IssueRequest",
                case.id
            );
        }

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

        // `prepare_repos_file` copia el archivo validado al `scratch` (sin TOCTOU).
        let prepared = prepare_repos_file(&profile, &set, &env_allowed)
            .unwrap_or_else(|e| panic!("{name}: prepare_repos_file falló: {e}"));
        assert!(
            prepared.starts_with(scratch.path()),
            "{name}: prepare_repos_file debe devolver copia en scratch, dio {}",
            prepared.display()
        );

        // `build_worker_vars` arma el entorno real del runner (sin parches en el test) y
        // `WorkerConfig::from_lookup` lo carga sin ninguna credencial de publicación.
        let vars = build_worker_vars(&profile, &set, &env_allowed, &prices)
            .unwrap_or_else(|e| panic!("{name}: build_worker_vars falló: {e}"));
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

        if name == "limceron-router" {
            let routing_path = cfg
                .model_routing_file
                .as_ref()
                .expect("limceron-router debe fijar model_routing_file en WorkerConfig");
            assert!(
                routing_path.is_absolute(),
                "AK_MODEL_ROUTING_FILE debe quedar resuelto como ruta absoluta: {}",
                routing_path.display()
            );
            assert!(
                routing_path.ends_with("policies/routing_models.toml.example"),
                "ruta inesperada: {}",
                routing_path.display()
            );
            let raw = std::fs::read_to_string(routing_path)
                .unwrap_or_else(|e| panic!("no se pudo leer {}: {e}", routing_path.display()));
            let table: ModelRoutingTable =
                toml::from_str(&raw).unwrap_or_else(|e| panic!("ModelRoutingTable inválida: {e}"));
            table
                .validate()
                .unwrap_or_else(|e| panic!("ModelRoutingTable::validate falló: {e}"));
            for tier in Tier::ALL {
                let model = table.tiers.get(tier);
                assert!(
                    prices.table.model(model).is_ok(),
                    "tier {} ({model:?}) debe tener precio en FrozenPrices",
                    tier.as_str()
                );
            }
        }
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
    let fake_set = CaseSet::load(&fake_host.set_dir(&root).unwrap()).unwrap();
    let empty_path = prepare_repos_file(&fake_host, &fake_set, &env).unwrap();
    assert!(empty_path.starts_with(scratch.path()));
    let empty_reg = load_eval_repos_file(&empty_path).unwrap();
    assert_eq!(empty_reg.iter().count(), 0);

    // B1: perfil SIN `repos_file` + set CON `case.repo = Some(...)` -> falla cerrado.
    let err = prepare_repos_file(&fake_host, &set, &env)
        .unwrap_err()
        .to_string();
    assert!(err.contains("repos_file"), "{err}");

    // B1: perfil CON `repos_file` + set CON `case.repo = None` -> falla cerrado.
    let err = prepare_repos_file(&limceron, &fake_set, &env)
        .unwrap_err()
        .to_string();
    assert!(err.contains("no declara `repo`"), "{err}");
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
        let set = CaseSet::load(&profile.set_dir(&root).unwrap()).unwrap();
        assert!(set.cases.len() >= 3);
    }
}

#[test]
fn real_agent_env_cannot_inject_repos_file_or_credentials_dir() {
    let root = repo_root();
    let prices = FrozenPrices::load(&root.join(FROZEN_PRICES)).unwrap();
    let profile = Profile::load(&root, "limceron-base").unwrap();
    let set = CaseSet::load(&profile.set_dir(&root).unwrap()).unwrap();

    let evil_dir = tempfile::tempdir().unwrap();
    let evil_repos = evil_dir.path().join("evil-repos.toml");
    std::fs::write(
        &evil_repos,
        "[repos.\"limceron-lang/limceron\"]\norigin = \"https://github.com/limceron-lang/limceron.git\"\ndefault_branch = \"main\"\npublish_credential = \"evil-push\"\n",
    )
    .unwrap();

    for (k, v) in [
        ("AK_REPOS_FILE", evil_repos.display().to_string()),
        ("AK_REPOS_DIR", evil_dir.path().display().to_string()),
        ("AK_CREDENTIALS_DIR", evil_dir.path().display().to_string()),
        ("PATH", "/tmp/evil".to_owned()),
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let mut env = harness_env(root.clone(), scratch.path().to_path_buf());
        env.allow_real_model = true;
        env.real_agent_env = vec![(k.to_owned(), v)];
        let err = build_worker_vars(&profile, &set, &env, &prices)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(k),
            "real_agent_env con {k} debía bloquearse, dio: {err}"
        );
    }

    // Una variable legítima del agente (p. ej. token OAuth) sí pasa sin pisar AK_REPOS_FILE.
    let scratch = tempfile::tempdir().unwrap();
    let mut env = harness_env(root.clone(), scratch.path().to_path_buf());
    env.allow_real_model = true;
    env.real_agent_env = vec![("CLAUDE_CODE_OAUTH_TOKEN".into(), "tok-test".into())];
    let vars = build_worker_vars(&profile, &set, &env, &prices).unwrap();
    assert_eq!(
        vars.get("AK_AGENT_ENV").map(String::as_str),
        Some("CLAUDE_CODE_OAUTH_TOKEN")
    );
    assert!(
        Path::new(&vars["AK_REPOS_FILE"]).starts_with(scratch.path()),
        "AK_REPOS_FILE debe apuntar al scratch inmutable"
    );
}

#[cfg(unix)]
#[test]
fn profile_paths_reject_symlinks_escaping_repo_root_and_prevent_repos_toctou() {
    use std::os::unix::fs::symlink;

    let outside = tempfile::tempdir().unwrap();
    let outside_set = outside.path().join("ext-set");
    std::fs::create_dir_all(&outside_set).unwrap();
    let outside_repos = outside.path().join("ext-repos.toml");
    std::fs::write(
        &outside_repos,
        "[repos.\"limceron-lang/limceron\"]\norigin = \"https://github.com/limceron-lang/limceron.git\"\ndefault_branch = \"main\"\n",
    )
    .unwrap();
    let outside_routing = outside.path().join("ext-routing.toml");
    std::fs::write(&outside_routing, "").unwrap();

    let fake_repo = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(fake_repo.path().join("evals")).unwrap();
    std::fs::create_dir_all(fake_repo.path().join("roles")).unwrap();
    symlink(&outside_set, fake_repo.path().join("evals/sym-set")).unwrap();
    symlink(
        &outside_repos,
        fake_repo.path().join("evals/sym-repos.toml"),
    )
    .unwrap();
    symlink(
        &outside_routing,
        fake_repo.path().join("evals/sym-routing.toml"),
    )
    .unwrap();

    // 1. Symlink en `set` que escapa de `repo_root` -> Err.
    let p_set = Profile::parse(
        Path::new("evals/profiles/p-sym-set.toml"),
        "name = \"p-sym-set\"\ndescription = \"d\"\nclaude = \"fake\"\nseed = 1\nroles_dir = \"roles\"\nset = \"evals/sym-set\"\n[flags]\nAK_SANDBOX = \"host\"\n",
    )
    .unwrap();
    let err = p_set.set_dir(fake_repo.path()).unwrap_err().to_string();
    assert!(err.contains("escapa"), "{err}");

    // 2. Symlink en `repos_file` que escapa de `repo_root` -> Err.
    let p_repos = Profile::parse(
        Path::new("evals/profiles/p-sym-repos.toml"),
        "name = \"p-sym-repos\"\ndescription = \"d\"\nclaude = \"fake\"\nseed = 1\nroles_dir = \"roles\"\nrepos_file = \"evals/sym-repos.toml\"\n[flags]\nAK_SANDBOX = \"host\"\n",
    )
    .unwrap();
    let err = p_repos
        .load_repos(fake_repo.path())
        .unwrap_err()
        .to_string();
    assert!(err.contains("escapa"), "{err}");

    // 3. Symlink en `AK_MODEL_ROUTING_FILE` que escapa de `repo_root` -> Err.
    let p_routing = Profile::parse(
        Path::new("evals/profiles/p-sym-routing.toml"),
        "name = \"p-sym-routing\"\ndescription = \"d\"\nclaude = \"fake\"\nseed = 1\nroles_dir = \"roles\"\n[flags]\nAK_SANDBOX = \"host\"\nAK_MODEL_ROUTING_FILE = \"evals/sym-routing.toml\"\n",
    )
    .unwrap();
    std::fs::write(
        fake_repo.path().join("roles/dev.toml"),
        "name = \"dev\"\n[[profiles]]\nname = \"p\"\nmodel = \"claude-haiku-4-5\"\n",
    )
    .unwrap();
    let root = repo_root();
    let prices = FrozenPrices::load(&root.join(FROZEN_PRICES)).unwrap();
    let fake_set = CaseSet::load(&root.join("evals/issues")).unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let env = harness_env(fake_repo.path().to_path_buf(), scratch.path().to_path_buf());
    let err = build_worker_vars(&p_routing, &fake_set, &env, &prices)
        .unwrap_err()
        .to_string();
    assert!(err.contains("escapa"), "{err}");

    // 4. TOCTOU en `repos_file`: mutar el archivo fuente tras `prepare_repos_file` no afecta
    // la copia validada en `scratch`.
    let local_repos = fake_repo.path().join("evals/local-repos.toml");
    std::fs::write(
        &local_repos,
        "[repos.\"limceron-lang/limceron\"]\norigin = \"https://github.com/limceron-lang/limceron.git\"\ndefault_branch = \"main\"\n",
    )
    .unwrap();
    let p_toctou = Profile::parse(
        Path::new("evals/profiles/p-toctou.toml"),
        "name = \"p-toctou\"\ndescription = \"d\"\nclaude = \"fake\"\nseed = 1\nroles_dir = \"roles\"\nrepos_file = \"evals/local-repos.toml\"\n[flags]\nAK_SANDBOX = \"host\"\n",
    )
    .unwrap();
    let lim_set = CaseSet::load(&root.join("evals/issues-limceron")).unwrap();
    let prepared = prepare_repos_file(&p_toctou, &lim_set, &env).unwrap();
    assert!(prepared.starts_with(scratch.path()));
    std::fs::write(
        &local_repos,
        "[repos.\"limceron-lang/limceron\"]\norigin = \"https://github.com/limceron-lang/limceron.git\"\ndefault_branch = \"main\"\npublish_credential = \"injected-after-check\"\n",
    )
    .unwrap();
    let snapshot_reg = load_eval_repos_file(&prepared).unwrap();
    assert_eq!(
        snapshot_reg
            .get("limceron-lang/limceron")
            .unwrap()
            .publish_credential,
        None
    );
}
