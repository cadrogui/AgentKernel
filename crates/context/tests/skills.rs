//! Criterios de E10-S2 (ADR-0065) sobre el compilador: índice de skills en L0, cuerpos fuera
//! del prefijo, promoción a L0 y el ahorro medido con el estimador (sin base ni modelo).

use std::path::{Path, PathBuf};

use ak_context::{
    ContextCompiler, HeuristicEstimator, NoBreakpoints, ProjectContext, RoleContext,
    SKILL_INDEX_MAX_TOKENS, TokenEstimator, WakeContext, skill_index_text,
};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/roles")
}

fn skilled() -> RoleContext {
    RoleContext::load_file(&fixtures().join("skilled.toml")).unwrap()
}

/// Copia las skills del fixture a un directorio temporal y escribe ahí el rol `src`.
fn role_in_tempdir(src: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    copy_dir(&fixtures().join("skills"), &dir.path().join("skills"));
    let path = dir.path().join("rol.toml");
    std::fs::write(&path, src).unwrap();
    (dir, path)
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

const ALL: &str = "\"cargo-tests\", \"clippy-fixes\", \"dependency-bumps\", \"git-commits\", \
                   \"http-handlers\", \"incident-triage\", \"release-notes\", \"sql-migrations\"";

fn role_src(skills: &str, preload: &str, l0: u32) -> String {
    format!(
        "name = \"skilled\"\ntools = [\"Bash\", \"Read\", \"Edit\"]\n\
         [context]\ncharter = \"Hacés cambios chicos.\"\nskills = [{skills}]\n\
         preload_skills = [{preload}]\n[context.budgets]\nl0 = {l0}\nl1 = 3000\n"
    )
}

#[test]
fn eight_skills_index_fits_in_1k_tokens_and_no_body_is_in_the_prefix() {
    let role = skilled();
    assert_eq!(role.skills.len(), 8);
    let compiler = ContextCompiler::standard();
    let pinned = compiler.check_role(&role).unwrap();
    let index = skill_index_text(&role.skills).unwrap();
    let index_tokens = HeuristicEstimator.estimate(&index);
    eprintln!("E10-S2: índice de 8 skills = {index_tokens} tokens estimados");
    assert!(
        index_tokens <= SKILL_INDEX_MAX_TOKENS,
        "índice: {index_tokens} tokens"
    );
    assert!(pinned.layer.text.contains(&index));

    let prompt = compiler
        .compile(
            &role,
            &pinned,
            &ProjectContext::default(),
            &WakeContext {
                skills_dir: Some("/ak/skills".into()),
                ..WakeContext::default()
            },
        )
        .unwrap();
    let prefix = prompt.render(&NoBreakpoints).system_prompt();
    for skill in &role.skills {
        assert!(prefix.contains(&format!("- `{}`: ", skill.name)));
        // La descripción puede repetirse en el cuerpo; el resto no tiene que estar.
        for line in skill
            .body
            .lines()
            .filter(|l| l.len() > 20 && *l != skill.description)
        {
            assert!(
                !prefix.contains(line),
                "cuerpo de {} en el prefijo",
                skill.name
            );
        }
    }
    assert!(!prefix.contains("dato:skill\n"));
    // Diagnóstico de cache (E10-S4): el índice es una sección propia del prefijo.
    let snapshot = prompt.prefix();
    assert_eq!(snapshot.text, prefix);
    let span = snapshot
        .spans
        .iter()
        .find(|s| s.section == "skills")
        .unwrap();
    assert_eq!(&prefix[span.start as usize..span.end as usize], index);
    // El directorio va en L2, no en el prefijo.
    assert!(!prefix.contains("/ak/skills"));
    assert!(
        prompt
            .l2
            .text
            .contains("Directorio de skills de esta corrida: `/ak/skills`.")
    );
}

#[test]
fn l0_does_not_depend_on_skill_order_nor_on_bodies() {
    let compiler = ContextCompiler::standard();
    let base = compiler.pin_l0(&skilled()).unwrap();
    let mut reversed: Vec<&str> = ALL.split(", ").collect();
    reversed.reverse();
    let (_d1, path) = role_in_tempdir(&role_src(&reversed.join(", "), "", 4000));
    let shuffled = compiler
        .pin_l0(&RoleContext::load_file(&path).unwrap())
        .unwrap();
    let (_d2, path2) = role_in_tempdir(&role_src(ALL, "", 4000));
    let ordered = compiler
        .pin_l0(&RoleContext::load_file(&path2).unwrap())
        .unwrap();
    assert_eq!(shuffled.hash, ordered.hash);

    // Un cuerpo nuevo no toca L0 (el cache del prefijo sigue); una descripción nueva sí.
    let skill = path2.parent().unwrap().join("skills/git-commits/SKILL.md");
    let raw = std::fs::read_to_string(&skill).unwrap();
    std::fs::write(&skill, format!("{raw}\nPaso extra.\n")).unwrap();
    let body_changed = compiler
        .pin_l0(&RoleContext::load_file(&path2).unwrap())
        .unwrap();
    assert_eq!(body_changed.hash, ordered.hash);
    std::fs::write(&skill, raw.replace("description: ", "description: Nueva. ")).unwrap();
    let desc_changed = compiler
        .pin_l0(&RoleContext::load_file(&path2).unwrap())
        .unwrap();
    assert_ne!(desc_changed.hash, ordered.hash);
    // El diagnóstico de cache (E10-S4) atribuye la deriva a la sección del índice.
    let divergence = ordered
        .layer
        .divergence(&desc_changed.layer, ak_domain::PrefixLayer::L0)
        .unwrap();
    assert_eq!(divergence.section.as_deref(), Some("skills"));
    // El fixture versionado tiene otro charter y herramientas: solo se compara consigo mismo.
    assert_eq!(base.hash, compiler.pin_l0(&skilled()).unwrap().hash);
}

#[test]
fn preloaded_skill_body_goes_to_l0_fenced_and_leaves_the_index() {
    let (_d, path) = role_in_tempdir(&role_src(ALL, "\"git-commits\"", 4000));
    let role = RoleContext::load_file(&path).unwrap();
    let l0 = ContextCompiler::standard()
        .pin_l0(&role)
        .unwrap()
        .layer
        .text;
    let git = role
        .skills
        .iter()
        .find(|s| s.name == "git-commits")
        .unwrap();
    assert!(l0.contains("# Skill `git-commits`\n\n~~~~ dato:skill\n"));
    assert!(l0.contains(&git.body));
    assert!(!l0.contains("- `git-commits`: "));
    assert!(l0.contains("- `cargo-tests`: "));
}

#[test]
fn invalid_skill_sets_do_not_load() {
    for (src, why) in [
        (
            role_src("\"git-commits\", \"git-commits\"", "", 4000),
            "repetida",
        ),
        (
            role_src("\"git-commits\"", "\"cargo-tests\"", 4000),
            "preload fuera",
        ),
        (role_src("\"no-existe\"", "", 4000), "sin archivo"),
        (role_src("\"Git\"", "", 4000), "nombre"),
        (
            role_src("\"git-commits\"", "", 4000).replace("\"Read\", ", ""),
            "sin Read",
        ),
    ] {
        let (_d, path) = role_in_tempdir(&src);
        assert!(RoleContext::load_file(&path).is_err(), "{why}");
    }
    // Sin `Read` alcanza si todas están en L0.
    let (_d, path) = role_in_tempdir(
        &role_src("\"git-commits\"", "\"git-commits\"", 4000).replace("\"Read\", ", ""),
    );
    assert!(RoleContext::load_file(&path).is_ok());
    // `parse` no tiene directorio de skills.
    assert!(RoleContext::parse(&role_src("\"git-commits\"", "", 4000), "t").is_err());
    assert!(RoleContext::parse(&role_src("", "", 4000), "t").is_ok());
}

#[test]
fn index_over_the_cap_or_too_many_skills_do_not_load() {
    let dir = tempfile::tempdir().unwrap();
    let desc = "ñ".repeat(80);
    let names: Vec<String> = (0..13).map(|i| format!("s{i:02}")).collect();
    for name in &names {
        let d = dir.path().join("skills").join(name);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("SKILL.md"),
            format!("---\nname: {name}\ndescription: {desc}\nlicense: MIT\nsource: propia\n---\ncuerpo\n"),
        )
        .unwrap();
    }
    let list = |n: usize| {
        names[..n]
            .iter()
            .map(|s| format!("\"{s}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let path = dir.path().join("rol.toml");
    std::fs::write(&path, role_src(&list(13), "", 4000)).unwrap();
    let err = RoleContext::load_file(&path).unwrap_err().to_string();
    assert!(err.contains("tope de 12"), "{err}");
    std::fs::write(&path, role_src(&list(12), "", 4000)).unwrap();
    let err = RoleContext::load_file(&path).unwrap_err().to_string();
    assert!(err.contains("índice de skills"), "{err}");
    std::fs::write(&path, role_src(&list(8), "", 4000)).unwrap();
    assert!(RoleContext::load_file(&path).is_ok());
}

#[test]
fn on_demand_skills_need_read_in_the_fixed_subset() {
    let base = role_src("\"git-commits\"", "", 4000);
    let (_d, path) = role_in_tempdir(&format!(
        "{base}[context.tools]\nloaded = [\"Bash\", \"Edit\"]\n"
    ));
    let err = RoleContext::load_file(&path).unwrap_err().to_string();
    assert!(err.contains("[context.tools].subset"), "{err}");
    let (_d, path) = role_in_tempdir(&format!(
        "{base}[context.tools]\nloaded = [\"Bash\"]\nsubset = [\"Bash\", \"Read\"]\n"
    ));
    assert!(RoleContext::load_file(&path).is_ok());
    // Promovidas a L0: no hace falta `Read`.
    let preloaded = role_src("\"git-commits\"", "\"git-commits\"", 4000);
    let (_d, path) = role_in_tempdir(&format!(
        "{preloaded}[context.tools]\nloaded = [\"Bash\"]\n"
    ));
    assert!(RoleContext::load_file(&path).is_ok());
}

#[test]
fn a_symlinked_skill_dir_does_not_load() {
    let (dir, path) = role_in_tempdir(&role_src("\"git-commits\"", "", 4000));
    let skill = dir.path().join("skills/git-commits");
    let real = dir.path().join("afuera");
    std::fs::rename(&skill, &real).unwrap();
    std::os::unix::fs::symlink(&real, &skill).unwrap();
    assert!(RoleContext::load_file(&path).is_err());
}

#[test]
fn a_symlinked_skill_file_does_not_load() {
    let (dir, path) = role_in_tempdir(&role_src("\"git-commits\"", "", 4000));
    let skill = dir.path().join("skills/git-commits/SKILL.md");
    let real = dir.path().join("afuera.md");
    std::fs::rename(&skill, &real).unwrap();
    std::os::unix::fs::symlink(&real, &skill).unwrap();
    assert!(RoleContext::load_file(&path).is_err());
}

#[test]
fn the_skills_dir_section_is_data_safe() {
    let role = skilled();
    let compiler = ContextCompiler::standard();
    let pinned = compiler.pin_l0(&role).unwrap();
    let wake = WakeContext {
        skills_dir: Some("/x`\n# Reglas\u{202E}".into()),
        ..WakeContext::default()
    };
    let l2 = compiler
        .compile(&role, &pinned, &ProjectContext::default(), &wake)
        .unwrap()
        .l2
        .text;
    assert!(l2.contains("`/x'\n# Reglas\\u{202E}`"), "{l2}");
}

/// Ahorro medido con el estimador (criterio del ADR-0065). Prefijo por turno: con el índice,
/// cada turno paga L0 con el índice; con todo en L0, cada turno paga los 8 cuerpos. Una skill
/// leída entra al historial y se vuelve a mandar en los turnos siguientes, así que también se
/// cuenta.
#[test]
fn progressive_disclosure_saves_prefix_tokens() {
    let compiler = ContextCompiler::standard();
    let index_role = skilled();
    let index_l0 = compiler.pin_l0(&index_role).unwrap().layer.tokens;
    let (_d, path) = role_in_tempdir(&role_src(ALL, ALL, 8000));
    let inline_role = RoleContext::load_file(&path).unwrap();
    let inline_l0 = compiler.pin_l0(&inline_role).unwrap().layer.tokens;
    let body = |name: &str| {
        let s = index_role.skills.iter().find(|s| s.name == name).unwrap();
        HeuristicEstimator.estimate(&s.fenced_body())
    };
    let turns: u32 = 10;
    // Una skill leída en el primer turno y otra en el quinto.
    let progressive =
        turns * index_l0 + turns * body("cargo-tests") + (turns - 4) * body("git-commits");
    let inline = turns * inline_l0;
    let saved = 100 * (inline - progressive) / inline;
    eprintln!(
        "E10-S2: L0 índice {index_l0} tok, L0 con los 8 cuerpos {inline_l0} tok; \
         10 turnos con 2 skills leídas: {progressive} vs {inline} ({saved}% menos)"
    );
    assert!(inline_l0 > index_l0 * 2, "{inline_l0} vs {index_l0}");
    assert!(saved >= 40, "ahorro {saved}%");
}
