use super::*;
const AT: &str = "2026-02-01T12:00:00.000001Z";
fn ready() -> Value {
    json!({"record":"ready","schema":SCHEMA,"map":{"id":9,"type":"hash","name":"visits","node":"node","boot_id":"boot","key_bytes":1,"value_bytes":1,"max_entries":8},"byte_order":"little","key_hex":"00","interval_seconds":0.1,"duration_seconds":0.3,"started_at":AT})
}
fn sample(slot: u64, byte: u8) -> Value {
    json!({"record":"sample","sequence":slot,"offset_ns":slot*100000000+7,"missed_intervals":0,"started_at":AT,"finished_at":AT,"state":"present","value_hex":format!("{byte:02x}")})
}
fn complete() -> Vec<Value> {
    vec![
        ready(),
        sample(0, 2),
        sample(1, 4),
        sample(2, 2),
        json!({"record":"end","reason":"duration","samples":3,"unavailable":0,"omitted":0,"missed_intervals":0,"elapsed_ns":300000017u64,"finished_at":AT}),
    ]
}
fn field(width: &str, offset: Option<u64>, size: usize) -> Field {
    Field::bind(
        &Args::default(),
        &json!({"type":"hash","value_bytes":size}),
        &json!({"encoding":width,"offset_bytes":offset,"unit":"hits"}),
    )
    .unwrap()
}
#[test]
fn complete_watch_keeps_both_edges_of_aba_change() {
    let (out, s) = report(&Args::default(), &complete()).unwrap();
    assert_eq!(s, 0);
    assert_eq!(out["samples"][1]["value_hex"], "04");
    assert_eq!(out["end"]["samples"], 3);
}
#[test]
fn open_window_retains_evidence_and_unknown_end() {
    let (out, s) = report(&Args::default(), &complete()[..3]).unwrap();
    assert_eq!(s, 1);
    assert!(out["end"].is_null());
    assert_eq!(out["samples"].as_array().unwrap().len(), 2);
}
#[test]
fn skipped_slots_use_actual_monotonic_offsets() {
    let mut rows = complete();
    rows.remove(2);
    rows[2]["missed_intervals"] = json!(1);
    rows[3]["samples"] = json!(2);
    rows[3]["missed_intervals"] = json!(1);
    assert_eq!(report(&Args::default(), &rows).unwrap().1, 1);
    rows[2]["sequence"] = json!(1);
    assert!(validate::stream(&rows).is_err());
}
#[test]
fn invalid_schedule_and_malformed_payloads_are_rejected() {
    for (k, v) in [
        ("duration_seconds", json!(3601)),
        ("interval_seconds", json!(0.01)),
        ("byte_order", json!("middle")),
        ("index", json!(1)),
        ("possible_cpus", json!([0])),
        ("key_hex", json!("ffff")),
        ("started_at", json!("yesterday")),
    ] {
        let mut r = complete();
        r[0][k] = v;
        assert!(validate::stream(&r).is_err(), "{k}")
    }
    for (k, v) in [
        ("value_hex", json!("zz")),
        ("state", json!("absent")),
        ("errno", json!(1)),
        ("record", json!("end")),
        ("missed_intervals", json!(1)),
        ("finished_at", json!("tomorrow")),
    ] {
        let mut r = complete();
        r[1][k] = v;
        assert!(validate::stream(&r).is_err(), "{k}")
    }
    for (k, v) in [
        ("elapsed_ns", json!(1)),
        ("samples", json!(2)),
        ("unavailable", json!(1)),
        ("omitted", json!(1)),
        ("missed_intervals", json!(1)),
    ] {
        let mut r = complete();
        r[4][k] = v;
        assert!(validate::stream(&r).is_err(), "{k}")
    }
}
#[test]
fn signed_byte_order_and_object_identity_are_verified() {
    let mut r = complete();
    r[0]["map"]["type"] = json!("array_of_maps");
    r[0]["map"]["key_bytes"] = json!(4);
    r[0]["map"]["value_bytes"] = json!(4);
    r[0]["byte_order"] = json!("big");
    r[0]["index"] = json!(1);
    r[0]["key_hex"] = json!("00000001");
    for s in &mut r[1..4] {
        s["value_hex"] = json!("00000007");
        s["referenced_object"] = json!({"kind":"map","id":7});
    }
    assert!(validate::stream(&r).is_ok());
    r[1]["referenced_object"]["id"] = json!(8);
    assert!(validate::stream(&r).is_err());
}
#[test]
fn counter_rates_use_elapsed_time_and_declared_byte_order() {
    let f = field("u16be", Some(1), 4);
    let mut x = sample(0, 0);
    x["value_hex"] = json!("ff0001ff");
    let mut y = sample(1, 0);
    y["value_hex"] = json!("ff0004ff");
    let out = f.interval(Some(&x), &y).unwrap();
    assert_eq!(out["delta"], 3);
    assert_eq!(out["rate_per_second"], 30.0);
    y["missed_intervals"] = json!(1);
    assert_eq!(f.interval(Some(&x), &y).unwrap()["state"], "gap");
}
#[test]
fn per_cpu_decrease_cannot_hide_in_an_increasing_total() {
    let f = field("u64le", None, 8);
    let make = |n: u64, values: [u64; 2]| json!({"record":"sample","sequence":n,"missed_intervals":0,"offset_ns":n*100,"state":"present","cpu_values":values.iter().enumerate().map(|(i,v)|json!({"cpu":i*2,"hex":format!("{:016x}",v.swap_bytes())})).collect::<Vec<_>>()});
    let x = make(0, [u64::MAX - 5, 9]);
    let y = make(1, [u64::MAX, 8]);
    let out = f.interval(Some(&x), &y).unwrap();
    assert_eq!(
        out["value"].to_string(),
        (u128::from(u64::MAX) + 8).to_string()
    );
    assert_eq!(out["state"], "decreased");
    assert_eq!(out["decreased_cpus"], json!([2]));
    assert_eq!(out["known_component_delta"], 5);
    assert!(out["delta"].is_null());
}
#[test]
fn a_missing_key_breaks_a_counter_series() {
    let f = field("u8", None, 1);
    let mut missing = sample(0, 1);
    missing["state"] = json!("absent");
    assert_eq!(
        f.interval(Some(&missing), &sample(1, 9)).unwrap()["state"],
        "baseline"
    );
}
#[test]
fn declaration_requires_an_in_bounds_scalar() {
    for (target, enc, offset) in [
        ("array_of_maps", "u32le", None),
        ("hash", "u16le", None),
        ("hash", "u16le", Some(3)),
        ("hash", "u8", Some(65536)),
    ] {
        let map = json!({"type":target,"value_bytes":4});
        assert!(Field::bind(
            &Args::default(),
            &map,
            &json!({"encoding":enc,"unit":"calls","offset_bytes":offset})
        )
        .is_err());
    }
}
#[test]
fn historical_point_comparison_is_recomputed() {
    let mut v: Value =
        serde_json::from_str(include_str!("../../tests/fixtures/array-readings.json")).unwrap();
    validate::points(&v).unwrap();
    v["comparison"] = json!("unchanged");
    assert!(validate::points(&v).is_err());
}
