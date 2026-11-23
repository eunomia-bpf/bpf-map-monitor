//! Exercise the installed CLI protocol through the binary, without BPF privileges.
use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};
fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bpf-map-monitor"))
        .args(args)
        .output()
        .unwrap()
}
fn json(args: &[&str]) -> Value {
    let r = run(args);
    assert!(
        matches!(r.status.code(), Some(0 | 1)),
        "{args:?}: {}",
        String::from_utf8_lossy(&r.stderr)
    );
    serde_json::from_slice(&r.stdout).unwrap()
}
#[test]
fn four_command_families_have_help_and_validate_input() {
    for cmd in [
        "list",
        "keys",
        "relations",
        "read",
        "watch",
        "access",
        "stats operations",
        "stats counter",
        "stats occupancy",
        "stats drops",
        "trace operations",
        "trace lifecycle",
        "trace replacements",
        "diff inventory",
        "diff bindings",
        "diff value",
        "report",
        "ui",
    ] {
        let mut args: Vec<_> = cmd.split_whitespace().collect();
        args.push("--help");
        assert!(run(&args).status.success(), "{cmd}");
    }
    for args in [
        &["read", "--map", "0", "--index", "1"][..],
        &["watch", "--interval", "NaN", "--key-hex", "xz"],
        &["trace", "operations", "--key-bytes", "17"],
        &["diff", "value", "--from", "/missing", "--map", "1"],
    ] {
        assert_eq!(run(args).status.code(), Some(2));
    }
}
#[test]
fn inventory_filter_direct_program_and_reference_counts() {
    let file = "docs/assets/inventory.json";
    let v = json(&[
        "list", "--from", file, "--filter", "requests", "--format", "json",
    ]);
    let rows = v["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], 11);
    assert_eq!(rows[0]["ref_ids"], serde_json::json!([75]));
    assert!(run(&["relations", "--from", file, "--map", "11", "--json"])
        .status
        .success());
    let none = json(&["list", "--from", file, "--filter", "no-such-name", "--json"]);
    assert_eq!(none["rows"], serde_json::json!([]));
}
#[test]
fn saved_observations_can_be_shared_without_a_kernel() {
    for f in [
        "docs/assets/activity.jsonl",
        "tests/fixtures/slot.jsonl",
        "tests/fixtures/hash-counts.jsonl",
        "tests/fixtures/syscall-counts.jsonl",
        "tests/fixtures/hash-occupancy.jsonl",
        "tests/fixtures/lifecycle.jsonl",
        "tests/fixtures/process-maps.json",
        "tests/fixtures/array-readings.json",
    ] {
        assert!(json(&["report", f, "--json"]).is_object(), "{f}");
    }
    let x = json(&[
        "diff",
        "value",
        "--from",
        "tests/fixtures/array-readings.json",
        "--json",
    ]);
    assert_eq!(x["samples"].as_array().unwrap().len(), 2);
}
#[test]
fn historical_object_names_do_not_establish_identity() {
    let v = json(&[
        "diff",
        "inventory",
        "tests/fixtures/inventory-before.json",
        "tests/fixtures/inventory-after.json",
        "--json",
    ]);
    assert!(v["by_type"].is_object());
    assert!(!v["rows"].as_array().unwrap().is_empty());
}
#[test]
fn replay_rejects_tampering_and_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let path = base.join("record");
    let mut v: Value =
        serde_json::from_slice(&fs::read("docs/assets/inventory.json").unwrap()).unwrap();
    v["id"] = "00".into();
    fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
    assert_eq!(
        run(&["report", path.to_str().unwrap(), "--json"])
            .status
            .code(),
        Some(2)
    );
    let link = base.join("link");
    std::os::unix::fs::symlink(
        Path::new("docs/assets/inventory.json")
            .canonicalize()
            .unwrap(),
        &link,
    )
    .unwrap();
    assert_eq!(
        run(&["report", link.to_str().unwrap(), "--json"])
            .status
            .code(),
        Some(2)
    );
}
