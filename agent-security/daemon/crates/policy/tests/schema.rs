//! Keeps `policies/schema/policy.schema.json` consistent with the Rust validator.

use policy::PolicyBundle;
use serde_json::Value;
use std::path::PathBuf;

fn policies_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../policies")
}

fn validator() -> jsonschema::Validator {
    let text =
        std::fs::read_to_string(policies_dir().join("schema/policy.schema.json")).expect("schema");
    let schema: Value = serde_json::from_str(&text).expect("schema is JSON");
    jsonschema::validator_for(&schema).expect("schema compiles")
}

fn yaml_to_json(text: &str) -> Value {
    serde_norway::from_str(text).expect("yaml")
}

#[test]
fn examples_satisfy_schema_and_validator() {
    let v = validator();
    for entry in std::fs::read_dir(policies_dir().join("examples")).expect("dir") {
        let path = entry.expect("entry").path();
        let text = std::fs::read_to_string(&path).expect("read");
        let json = yaml_to_json(&text);
        let errors: Vec<String> = v.iter_errors(&json).map(|e| e.to_string()).collect();
        assert!(errors.is_empty(), "{}: {errors:?}", path.display());
        PolicyBundle::parse(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    }
}

#[test]
fn structurally_invalid_documents_fail_both() {
    let v = validator();
    let cases = [
        "schema_version: 2\npolicy_id: p\nversion: 1\n",
        "schema_version: 1\npolicy_id: 'bad id'\nversion: 1\n",
        "schema_version: 1\npolicy_id: p\nversion: -1\n",
        "schema_version: 1\npolicy_id: p\nversion: 1\nmode: block\n",
        "schema_version: 1\npolicy_id: p\nversion: 1\nextra: true\n",
        "schema_version: 1\npolicy_id: p\nversion: 1\nrules:\n  - {id: a, subjects: {agents: ['*'], applies_to_unknown: true}, actions: [file.read], effect: allow}\n",
        "schema_version: 1\npolicy_id: p\nversion: 1\nrules:\n  - {id: a, subjects: {agents: ['*']}, actions: [file.read], objects: {paths: [relative/x]}, effect: deny}\n",
        "schema_version: 1\npolicy_id: p\nversion: 1\nrules:\n  - {id: a, subjects: {agents: ['*']}, actions: [file.read], effect: audit, observe_only: true}\n",
    ];
    for doc in cases {
        assert!(!v.is_valid(&yaml_to_json(doc)), "schema accepted: {doc}");
        assert!(
            PolicyBundle::parse(doc).is_err(),
            "validator accepted: {doc}"
        );
    }
}

#[test]
fn round_trip_serialization_preserves_hash() {
    let text = std::fs::read_to_string(policies_dir().join("examples/protect-secrets.yaml"))
        .expect("read");
    let a = PolicyBundle::parse(&text).expect("parse");
    let json = serde_json::to_string(&a).expect("ser");
    let b = PolicyBundle::parse(&json).expect("reparse");
    assert_eq!(a.sha256(), b.sha256());
    assert!(validator().is_valid(&serde_json::from_str::<Value>(&json).expect("json")));
}
