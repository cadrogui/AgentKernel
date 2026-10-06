#![forbid(unsafe_code)]
//! `docs/openapi.json` es la copia versionada del documento que genera el código (E9-S1).

use std::path::Path;

#[test]
fn versioned_openapi_matches_the_generated_one() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/openapi.json");
    let versioned = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("no se pudo leer {}: {e}", path.display()));
    assert!(
        versioned == ak_api::openapi_json(),
        "docs/openapi.json está desactualizado: regenerarlo con `just openapi` y commitearlo"
    );
}

#[test]
fn every_operation_declares_auth_and_the_auth_errors() {
    let spec: serde_json::Value = serde_json::from_str(&ak_api::openapi_json()).unwrap();
    let paths = spec["paths"].as_object().unwrap();
    assert!(!paths.is_empty());
    for (path, item) in paths {
        assert!(path.starts_with("/v1/"), "{path}");
        for (method, op) in item.as_object().unwrap() {
            let responses = op["responses"].as_object().unwrap();
            for status in ["401", "403"] {
                assert!(
                    responses.contains_key(status),
                    "{method} {path} no declara {status}"
                );
            }
            assert!(
                op["security"][0]["api_key"].is_array(),
                "{method} {path} sin security"
            );
        }
    }
}
