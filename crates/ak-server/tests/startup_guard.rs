#![forbid(unsafe_code)]
//! ADR-0024: `ak-server serve` nunca recibe la URL administrativa; aborta antes de conectar.

#[test]
fn serve_refuses_the_admin_url_in_its_environment() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ak-server"))
        .arg("serve")
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("RUST_LOG", "error")
        .env(
            "AK_APP_DATABASE_URL",
            "postgres://agentkernel_app:x@127.0.0.1:1/nada",
        )
        .env(
            "AK_ADMIN_DATABASE_URL",
            "postgres://agentkernel_admin:x@127.0.0.1:1/nada",
        )
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("AK_ADMIN_DATABASE_URL"), "{stderr}");
    assert!(!stderr.contains("agentkernel_admin:x"), "{stderr}");
}

#[test]
fn serve_refuses_invalid_repos_file() {
    let dir = tempfile::tempdir().unwrap();
    let bad_repos = dir.path().join("repos.toml");
    std::fs::write(&bad_repos, "clave_invalida = 1\n").unwrap();
    let policies_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies");
    let routing_file = policies_dir.join("routing.toml");

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ak-server"))
        .arg("serve")
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("RUST_LOG", "error")
        .env("AK_ROUTING_FILE", &routing_file)
        .env("AK_POLICIES_DIR", &policies_dir)
        .env("AK_REPOS_FILE", &bad_repos)
        .env(
            "AK_APP_DATABASE_URL",
            "postgres://agentkernel_app:x@127.0.0.1:1/nada",
        )
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("AK_REPOS_FILE"), "{stderr}");
}

#[test]
fn serve_refuses_github_secret_without_allowed_repos() {
    let policies_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies");
    let routing_file = policies_dir.join("routing.toml");

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ak-server"))
        .arg("serve")
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("RUST_LOG", "error")
        .env("AK_ROUTING_FILE", &routing_file)
        .env("AK_POLICIES_DIR", &policies_dir)
        .env("AK_GITHUB_WEBHOOK_SECRET", "secreto-falso")
        .env("AK_GITHUB_SELF_LOGINS", "agentkernel[bot]")
        .env(
            "AK_APP_DATABASE_URL",
            "postgres://agentkernel_app:x@127.0.0.1:1/nada",
        )
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("AK_GITHUB_ALLOWED_REPOS"), "{stderr}");
    assert!(!stderr.contains("secreto-falso"), "{stderr}");
}

#[test]
fn serve_refuses_allowed_repo_casing_mismatch_with_registry() {
    let dir = tempfile::tempdir().unwrap();
    let repos_file = dir.path().join("repos.toml");
    std::fs::write(
        &repos_file,
        "[repos.\"acme/api\"]\norigin = \"https://github.com/acme/api.git\"\ndefault_branch = \"main\"\n",
    )
    .unwrap();
    let policies_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies");
    let routing_file = policies_dir.join("routing.toml");

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ak-server"))
        .arg("serve")
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("RUST_LOG", "error")
        .env("AK_ROUTING_FILE", &routing_file)
        .env("AK_POLICIES_DIR", &policies_dir)
        .env("AK_REPOS_FILE", &repos_file)
        .env("AK_GITHUB_WEBHOOK_SECRET", "secreto-falso")
        .env("AK_GITHUB_SELF_LOGINS", "agentkernel[bot]")
        .env("AK_GITHUB_ALLOWED_REPOS", "Acme/API")
        .env(
            "AK_APP_DATABASE_URL",
            "postgres://agentkernel_app:x@127.0.0.1:1/nada",
        )
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Acme/API") && stderr.contains("acme/api"),
        "{stderr}"
    );
}
