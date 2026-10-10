//! Golden de L0 del rol fixture (`crates/ak-worker/tests/fixtures/roles/dev.toml`): bytes y
//! hash versionados en `tests/golden/`. Cualquier byte variable (fecha, pid, host) o cambio de
//! plantilla hace fallar este test. Si el cambio es intencional, regenerar con
//! `just context-golden` (o `AK_UPDATE_GOLDEN=1 cargo test -p ak-context --test golden`) y
//! revisar el diff.

use std::path::{Path, PathBuf};

use ak_context::{ContextCompiler, L0Hash, RoleContext};

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

#[test]
fn l0_of_the_fixture_role_matches_the_golden() {
    let role_file =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../ak-worker/tests/fixtures/roles/dev.toml");
    let role = RoleContext::load_file(&role_file).unwrap();
    let pinned = ContextCompiler::standard().check_role(&role).unwrap();
    let (text_path, hash_path) = (dir().join("dev.l0.txt"), dir().join("dev.l0.sha256"));

    if std::env::var_os("AK_UPDATE_GOLDEN").is_some() {
        std::fs::create_dir_all(dir()).unwrap();
        std::fs::write(&text_path, &pinned.layer.text).unwrap();
        std::fs::write(&hash_path, format!("{}\n", pinned.hash)).unwrap();
    }

    let golden = std::fs::read_to_string(&text_path).unwrap();
    let golden_hash = std::fs::read_to_string(&hash_path).unwrap();
    assert_eq!(
        pinned.layer.text, golden,
        "L0 cambió; ver la cabecera de este test"
    );
    assert_eq!(pinned.hash.as_str(), golden_hash.trim());
    assert_eq!(L0Hash::of(&golden).as_str(), golden_hash.trim());
}
