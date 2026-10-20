//! Golden de L0 de los roles fixture (`crates/ak-worker/tests/fixtures/roles/dev.toml` y, con
//! skills, `tests/fixtures/roles/skilled.toml`): bytes y
//! hash versionados en `tests/golden/`. Cualquier byte variable (fecha, pid, host) o cambio de
//! plantilla hace fallar este test. Si el cambio es intencional, regenerar con
//! `just context-golden` (o `AK_UPDATE_GOLDEN=1 cargo test -p ak-context --test golden`) y
//! revisar el diff.

use std::path::{Path, PathBuf};

use ak_context::{ContextCompiler, L0Hash, RoleContext};

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

/// Compara L0 del rol `role_file` con `tests/golden/<name>.l0.{txt,sha256}`.
fn check_golden(role_file: &Path, name: &str) {
    let role = RoleContext::load_file(role_file).unwrap();
    let pinned = ContextCompiler::standard().check_role(&role).unwrap();
    let text_path = dir().join(format!("{name}.l0.txt"));
    let hash_path = dir().join(format!("{name}.l0.sha256"));

    if std::env::var_os("AK_UPDATE_GOLDEN").is_some() {
        std::fs::create_dir_all(dir()).unwrap();
        std::fs::write(&text_path, &pinned.layer.text).unwrap();
        std::fs::write(&hash_path, format!("{}\n", pinned.hash)).unwrap();
    }

    let golden = std::fs::read_to_string(&text_path).unwrap();
    let golden_hash = std::fs::read_to_string(&hash_path).unwrap();
    assert_eq!(
        pinned.layer.text, golden,
        "L0 de {name} cambió; ver la cabecera de este test"
    );
    assert_eq!(pinned.hash.as_str(), golden_hash.trim());
    assert_eq!(L0Hash::of(&golden).as_str(), golden_hash.trim());
}

#[test]
fn l0_of_the_fixture_role_matches_the_golden() {
    check_golden(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../ak-worker/tests/fixtures/roles/dev.toml"),
        "dev",
    );
}

/// Rol con 8 skills (E10-S2, ADR-0065): el índice entra en L0 y los cuerpos no.
#[test]
fn l0_of_the_role_with_skills_matches_the_golden() {
    check_golden(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/roles/skilled.toml"),
        "skilled",
    );
}
