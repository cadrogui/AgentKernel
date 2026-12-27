//! Carga y validación del set `evals/issues-limceron/` (C-07) sin Docker ni red.

use std::path::Path;

use ak_evals::CaseSet;

#[test]
fn the_limceron_audit_set_loads_all_thirty_dev_cases() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../evals/issues-limceron");
    let set = CaseSet::load(&dir).expect("el set evals/issues-limceron/ debe cargar sin errores");

    assert_eq!(set.meta.name, "limceron-auditoria");
    assert_eq!(set.meta.version, 1);
    assert_eq!(set.sha256.len(), 64);
    assert_eq!(
        set.cases.len(),
        30,
        "el set de Limceron debe tener exactamente 30 casos tras C-07c"
    );

    for case in &set.cases {
        assert_eq!(case.role, "dev", "caso {} debe ser role = dev", case.id);
        assert_eq!(
            case.repo.as_deref(),
            Some("limceron-lang/limceron"),
            "caso {} debe declarar repo = limceron-lang/limceron",
            case.id
        );
        assert!(
            !case.verify_cmd.trim().is_empty(),
            "caso {} debe tener verify_cmd no vacío",
            case.id
        );
        assert!(
            case.fake.is_none(),
            "caso {} no debe traer sección [fake]",
            case.id
        );
        assert!(!case.provenance.source.trim().is_empty());
        assert!(!case.provenance.license.trim().is_empty());
    }
}
