//! Compatibility contracts for files that outlive the collector that produced them.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    os::unix::{ffi::OsStrExt, fs::symlink},
};
const INVENTORY: &[u8] = include_bytes!("../../tests/fixtures/inventory-before.json");
const BINDINGS: &[u8] = include_bytes!("../../tests/fixtures/bindings/before.json");
fn signed(mut envelope: Value) -> Value {
    envelope["id"] = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&envelope["observation"]).unwrap())
    )
    .into();
    envelope
}
fn payload(rec: &Value) -> Value {
    input::json(
        &STANDARD
            .decode(rec["stdout_b64"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap()
}
fn set_payload(rec: &mut Value, v: &Value) {
    rec["stdout_b64"] = STANDARD.encode(serde_json::to_vec(v).unwrap()).into()
}
fn inventory_schema(version: u8) -> Value {
    let mut env = input::json(if version == 2 { BINDINGS } else { INVENTORY }).unwrap();
    let b = &mut env["observation"];
    b["schema"] = format!("bpf-map-monitor/map-observation/v{version}").into();
    match version {
        1 => {}
        2 => {
            let mut fallback = b["sources"]["pin"].clone();
            fallback["argv"] = json!([
                "/usr/bin/python3",
                "-I",
                "-m",
                "bpf_map_monitor.pin_metadata",
                b["pin_path"]
            ]);
            b["sources"]["pin"]["exit_code"] = 1.into();
            b["sources"]["pin"]["failure"] = "nonzero_exit".into();
            b["sources"]["pin_read"] = fallback;
        }
        3 => {
            let mut refs = b["sources"]["programs"].clone();
            let r = payload(&refs);
            let results=r.as_array().unwrap().iter().map(|p|json!({"id":p["id"],"tag":p["tag"].as_str().unwrap_or("0102030405060708"),"map_ids":p["map_ids"].as_array().cloned().unwrap_or_default()})).collect::<Vec<_>>();
            refs["argv"] = json!([
                "/usr/bin/python3",
                "-I",
                "-m",
                "bpf_map_monitor.program_refs",
                "--ids-file",
                "/tmp/capture/program-ids.json"
            ]);
            set_payload(&mut refs, &json!(results));
            refs["started_at"] = refs["finished_at"].clone();
            b["sources"]["program_refs"] = refs;
        }
        4 | 5 => {
            for (role, metadata) in [
                (
                    "maps",
                    json!({"id":101,"name":"sessions","type_number":1,"type":"hash","flags":0,"bytes_key":4,"bytes_value":8,"max_entries":16}),
                ),
                (
                    "programs",
                    json!({"id":25,"type_number":5,"type":"tracepoint","map_ids":[101]}),
                ),
            ] {
                let rec = &mut b["sources"][role];
                if version == 4 {
                    rec["argv"] = json!([
                        "/usr/bin/python3",
                        "-I",
                        "-m",
                        "bpf_map_monitor.native_inventory",
                        role
                    ])
                } else {
                    rec.as_object_mut().unwrap().remove("argv");
                    rec["method"] =
                        json!({"reader":"libbpf","operation":format!("enumerate-{role}")})
                }
                set_payload(
                    rec,
                    &json!({"role":role,"rows":[{"id":metadata["id"],"state":"read","metadata":metadata}],"stop":"end","error":null}),
                );
            }
        }
        _ => unreachable!(),
    }
    signed(env)
}

#[test]
fn all_saved_inventory_schemas_recover_verified_sources() {
    for v in 1..=5 {
        let env = inventory_schema(v);
        let s = Sample::new(&env, "capture").unwrap();
        assert_eq!(s.status("maps"), "ok");
        assert_eq!(s.status("programs"), "ok");
        match v {
            2 => {
                assert_eq!(s.status("pin_read"), "ok");
                assert_ne!(s.view["pinned_map"], Value::Null)
            }
            3 => assert_eq!(s.coverage()["kernel_verified"], s.programs().len()),
            4 | 5 => {
                assert_eq!(s.details(101)["ref_ids"], json!([25]));
                assert_eq!(s.coverage()["enumeration_complete"], true)
            }
            _ => assert_eq!(s.coverage(), Value::Null),
        }
        let mut corrupted = env.clone();
        corrupted["observation"]["before"]["node"] = "different-host".into();
        assert!(observation::decode(&corrupted).is_err());
        let rec = &mut corrupted["observation"]["sources"]["maps"];
        if v == 5 {
            rec["method"]["operation"] = "program-map-ids".into()
        } else {
            rec["argv"][0] = "changed".into()
        }
        assert!(
            observation::decode(&signed(corrupted)).is_err(),
            "v{v} accepted a different collector"
        );
    }
}
#[test]
fn retained_rows_resolve_the_list_or_its_pin_fallback() {
    let mut env = inventory_schema(2);
    let s = Sample::new(&env, "with inventory").unwrap();
    let mid = s.view["pinned_map"]["id"].as_u64().unwrap();
    let listed = s.view["maps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == mid)
        .unwrap();
    assert!(std::ptr::eq(s.map(mid).unwrap(), listed));
    let rec = &mut env["observation"]["sources"]["maps"];
    set_payload(rec, &json!([]));
    let s = Sample::new(&signed(env), "pin only").unwrap();
    assert_eq!(s.map_ids().collect::<Vec<_>>(), vec![mid]);
    assert!(std::ptr::eq(s.map(mid).unwrap(), &s.view["pinned_map"]));
    assert_eq!(s.details(mid)["metadata_source"], "read-only pin");
}
#[test]
fn source_failures_and_scope_losses_are_never_zero_edges() {
    let mut env = inventory_schema(5);
    let rec = &mut env["observation"]["sources"]["programs"];
    set_payload(
        rec,
        &json!({"role":"programs","rows":[{"id":25,"state":"unreadable","error":{"errno":13,"message":"Access denied."}}],"stop":"end","error":null}),
    );
    let s = Sample::new(&signed(env.clone()), "partial").unwrap();
    assert_eq!(s.status("programs"), "partial");
    assert!(s.details(101)["refs"].is_null());
    assert_eq!(s.details(101)["ref_coverage"], "partial");
    env["observation"]["after"]["boot_id"] = Value::Null;
    let s = Sample::new(&signed(env.clone()), "unknown scope").unwrap();
    assert!(s.details(101)["ref_ids"].is_null());
    assert!(s.coverage().is_null());
    let rec = &mut env["observation"]["sources"]["maps"];
    set_payload(
        rec,
        &json!({"role":"maps","rows":[{"id":1,"state":"vanished","error":{"errno":1,"message":"Wrong errno"}}],"stop":"end","error":null}),
    );
    let s = Sample::new(&signed(env), "invalid").unwrap();
    assert_eq!(s.status("maps"), "invalid");
    assert!(s.details(101)["observed"].is_null());
}
#[test]
fn saved_session_does_not_trust_a_duplicate_digest() {
    let env = inventory_schema(1);
    let mut s = Session::default();
    s.add(&env, "first").unwrap();
    s.add(&env, "copy").unwrap();
    assert_eq!(s.samples.len(), 1);
    let mut tampered = env;
    tampered["observation"]["after"]["node"] = "tampered".into();
    assert!(s.add(&tampered, "bad duplicate").is_err());
}
#[test]
fn evidence_json_has_distinct_numbers_and_objects_and_bounded_complexity() {
    assert!(input::json(br#"{"a":3,"\u0061":4}"#).is_err());
    assert!(input::json(&[b'['; 33]).is_err());
    assert!(input::json(&[b'8'; 129]).is_err());
    assert!(input::json(b"1e999").is_err());
    assert!(input::json(br#"{"$serde_json::private::Number":"42"}"#)
        .unwrap()
        .is_object());
    assert_eq!(
        input::json(b"18446744073709551615").unwrap().as_u64(),
        Some(u64::MAX)
    );
    assert_eq!(decode_text(b"\xff\x80"), r"\xff\x80");
}
#[test]
fn read_alias_directory_refuses_symlink_and_fifo_leaves() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("captures");
    std::fs::create_dir(&dir).unwrap();
    let alias = temp.path().join("alias");
    symlink(&dir, &alias).unwrap();
    std::fs::write(dir.join("log"), b"abcd").unwrap();
    symlink(dir.join("log"), dir.join("link")).unwrap();
    let fifo = dir.join("pipe");
    let name = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    assert_eq!(read(&alias.join("log"), 4).unwrap(), b"abcd");
    for file in ["pipe", "link"] {
        assert!(read(&alias.join(file), 16).is_err())
    }
    assert!(read(&alias.join("log"), 3).is_err());
}
fn report_args() -> Args {
    Args::parse(["bpf-map-monitor", "report", "capture", "--json"]).unwrap()
}
#[test]
fn replay_validates_a_window_before_filtering_and_preserves_unknown_losses() {
    let orig = include_bytes!("../../tests/fixtures/slot.jsonl");
    let mut rows = replay::parse(orig).unwrap();
    let h = report_args();
    let (v, status) = summarize(&h, &rows).unwrap();
    assert_eq!(status, 0);
    assert_eq!(v["events"][0]["old_id"], 38);
    assert_eq!(v["events"][0]["new_id"], 70);
    let end = rows.pop().unwrap();
    let mut prefix = Vec::new();
    for r in &rows {
        prefix.extend(serde_json::to_vec(r).unwrap());
        prefix.push(b'\n')
    }
    prefix.extend(b"{\"record\":");
    let (v, status) = summarize(&h, &replay::parse(&prefix).unwrap()).unwrap();
    assert_eq!(status, 1);
    assert!(v["coverage"]["lost"].is_null());
    assert_eq!(v["coverage"]["unreadable_tail_bytes"], 10);
    prefix.push(b'\n');
    assert!(replay::parse(&prefix).is_err());
    let mut false_end = end;
    false_end["lost"] = 100.into();
    rows.push(false_end);
    assert!(summarize(&h, &rows).is_err());
}
#[test]
fn lifecycle_and_measurement_families_preserve_units_and_exit_status() {
    let cases: [(&[u8], &str, Value); 5] = [
        (
            include_bytes!("../../tests/fixtures/lifecycle.jsonl"),
            "coverage",
            json!("lifecycle"),
        ),
        (
            include_bytes!("../../tests/fixtures/hash-counts.jsonl"),
            "coverage",
            json!("hash-endpoints"),
        ),
        (
            include_bytes!("../../tests/fixtures/syscall-counts.jsonl"),
            "coverage",
            json!("userspace"),
        ),
        (
            include_bytes!("../../tests/fixtures/hash-occupancy.jsonl"),
            "missing_samples",
            json!(0),
        ),
        (
            include_bytes!("../../tests/fixtures/process-maps.json"),
            "status",
            json!("ok"),
        ),
    ];
    for (bytes, key, expected) in cases {
        let rows = replay::parse(bytes).unwrap();
        let (v, code) = summarize(&report_args(), &rows).unwrap();
        assert_eq!(code, 0);
        assert_eq!(
            if key == "coverage" {
                &v[key]["source"]
            } else {
                &v[key]
            },
            &expected
        )
    }
}

#[test]
fn hostile_stream_cannot_disguise_a_scalar_or_foreign_schema() {
    assert!(replay::parse(b"42\n{\"x\":").is_err());
    let mut reading =
        input::json(include_bytes!("../../tests/fixtures/array-readings.json")).unwrap();
    reading["schema"] = "other-application/v1".into();
    assert!(summarize(&report_args(), &[reading]).is_err());
}
#[test]
fn pressure_checks_units_boundaries_and_missing_samples() {
    for (metric, kind, unit) in [
        ("hash-members", "lru_percpu_hash", "entries"),
        ("ring-backlog", "ringbuf", "bytes"),
        ("cpumap-drops", "cpumap", "packets"),
    ] {
        let header = json!({"record":"ready","schema":"bpf-map-monitor/map-pressure/v1","metric":metric,"map":{"id":2,"name":"test","node":"linux","boot_id":"boot","type":kind,"max_entries":4},"interval_ns":100000000,"duration_ns":100000000,"monotonic_ns":1,"started_at":"2026-11-21T13:00:00Z"});
        let mut rows = vec![
            header,
            json!({"record":"sample","sequence":0,"state":"read","begin_ns":0,"end_ns":10,"value":1}),
            json!({"record":"sample","sequence":1,"state":"read","begin_ns":100000000,"end_ns":100000010,"value":3}),
            json!({"record":"end","reason":"duration","missed":0,"unavailable":0,"samples":2,"elapsed_ns":100000010,"finished_at":"2026-11-21T13:00:00.1Z"}),
        ];
        let (data, code) = summarize(&report_args(), &rows).unwrap();
        assert_eq!(code, 0);
        assert_eq!(data["unit"], unit);
        rows[2]["value"] = json!(if metric == "cpumap-drops" { 0 } else { 5 });
        assert!(summarize(&report_args(), &rows).is_err());
        rows.truncate(2);
        let (data, code) = summarize(&report_args(), &rows).unwrap();
        assert_eq!(code, 1);
        assert!(data["end"].is_null())
    }
}
#[test]
fn inventory_dimensions_and_incomplete_reference_counts() {
    assert_eq!(capacity_label(&json!({"type":3,"max_entries":1})), "1 slot");
    assert_eq!(
        capacity_label(&json!({"type":"queue","max_entries":3})),
        "3 elements"
    );
    assert_eq!(
        capacity_label(&json!({"type":"ringbuf","max_entries":4096})),
        "4096 B"
    );
    assert_eq!(
        reference_count_label(&json!({"refs":null,"ref_ids":[7,8]})),
        "≥2"
    );
    assert_eq!(
        reference_count_label(&json!({"refs":null,"ref_ids":[]})),
        "?"
    );
}

fn directory_observation(bindings: Value, visited: usize, unreadable: usize, stop: &str) -> Value {
    let mut env = inventory_schema(5);
    let body = &mut env["observation"];
    body["schema"] = "bpf-map-monitor/map-observation/v6".into();
    let mut rec = body["sources"]["programs"].clone();
    rec["started_at"] = rec["finished_at"].clone();
    rec["method"] = json!({"reader":"libbpf","operation":"scan-pin-directory","path":"/maps"});
    set_payload(
        &mut rec,
        &json!({"bindings":bindings, "visited":visited,"unreadable":unreadable,"stop":stop}),
    );
    body["sources"]["pin_directory"] = rec;
    let rec = &mut body["sources"]["maps"];
    let mut data = payload(rec);
    data["rows"][0]["metadata"]["name"] = "0123456789abcde".into();
    set_payload(rec, &data);
    signed(env)
}

#[test]
fn pin_directory_keeps_names_and_reports_coverage() {
    let pins = json!([{"id":101,"path":"/maps/app_long_map_name"},{"id":101,"path":"/maps/other/app_long_map_name"}]);
    let env = directory_observation(pins, 4, 1, "end");
    let (list, view) = terminal_inventory(&env, false, "name", false).unwrap();
    let row = &list["rows"][0];
    assert_eq!(row["name"], "0123456789abcde");
    assert_eq!(map_display_name(row), "app_long_map_name");
    assert!(map_matches(row, "/maps/other/", false) && map_matches(row, "abcde", false));
    assert_eq!(view["sources"]["pin_directory"]["status"], "partial");
    assert!(!Sample::new(&env, "test").unwrap().usable());
    let ambiguous = directory_observation(
        json!([{"id":101,"path":"/maps/alias_a"},{"id":101,"path":"/maps/alias_b"}]),
        2,
        0,
        "end",
    );
    let (list, _) = terminal_inventory(&ambiguous, false, "name", false).unwrap();
    assert_eq!(map_display_name(&list["rows"][0]), "0123456789abcde");
    assert_eq!(list["rows"][0]["pin_paths"].as_array().unwrap().len(), 2);
    for bad in ["/maps/../outside", "/maps", "/maps//a", "/maps-extra/name"] {
        let env = directory_observation(json!([{"id":101,"path":bad}]), 1, 0, "end");
        let (list, view) = terminal_inventory(&env, false, "id", false).unwrap();
        assert_eq!(view["sources"]["pin_directory"]["status"], "invalid");
        assert!(list["rows"][0].get("pin_paths").is_none());
    }
    let mut moved = env;
    moved["observation"]["after"]["mount_namespace"] = "mnt:[1]".into();
    let (list, _) = terminal_inventory(&signed(moved), false, "id", false).unwrap();
    assert!(list["rows"][0].get("pin_paths").is_none());
}

#[test]
fn default_inventory_shows_program_refs_and_capacity_sort_shows_capacity() {
    let env = inventory_schema(5);
    let (default, _) = terminal_inventory(&env, false, "id", false).unwrap();
    let (ordered, _) = terminal_inventory(&env, false, "capacity", false).unwrap();
    let text = |view| inventory_lines(view, false).join("\n");
    assert!(text(&default).contains("Referencing programs"));
    assert!(!text(&default).contains("Capacity"));
    assert!(text(&ordered).contains("Capacity"));
    assert!(default["rows"][0]["max_entries"].is_number());
}
