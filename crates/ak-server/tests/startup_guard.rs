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
