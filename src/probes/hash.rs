use super::{linux::*, stream::Stream};
use anyhow::{ensure, Result};
use libbpf_sys as b;
use serde_json::{json, Value};
use std::{mem::size_of, thread, time::Duration};
const SINGLE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/hash_endpoints.bpf.o"));
const SERIES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/hash_endpoints_series.bpf.o"));
fn outcome(index: u32, result: i32, count: u64) -> Result<Value> {
    ensure!(result == 0 && index < 8196, "invalid hash return counter");
    if !(2..8194).contains(&index) {
        Ok(
            json!({"operation":if index<2{"lookup"}else{"lookup_wrapper"},"outcome":if index%2==0{"missing"}else{"found"},"result":null,"errno":null,"count":count}),
        )
    } else {
        let err = if index < 4098 {
            index - 2
        } else {
            index - 4098
        };
        Ok(
            json!({"operation":if index<4098{"update"}else{"delete"},"outcome":if err==0{"success"}else{"error"},"result":-i64::from(err),"errno":err,"count":count}),
        )
    }
}
fn counts(obj: &Object, phase: u32) -> Result<Vec<Value>> {
    let raw = obj.read("buckets", &phase.to_ne_bytes(), 8196 * 8)?;
    let mut rows = vec![];
    for (index, chunk) in raw.chunks_exact(8).enumerate() {
        let n = u64_at(chunk, 0);
        if n > 0 {
            rows.push(outcome(index as u32, 0, n)?);
        }
    }
    Ok(rows)
}
fn arm(obj: &Object, g: &mut Gate, start: u64, deadline: u64, id: u32, phase: u32) -> Result<()> {
    let mut w = [0u64.to_ne_bytes(), deadline.to_ne_bytes()].concat();
    w.extend(id.to_ne_bytes());
    w.extend(phase.to_ne_bytes());
    g.open(obj, w, start)
}
fn calibrate(obj: &Object, g: &mut Gate) -> Result<Value> {
    let fd = obj.fd("private_check")?;
    let mut meta = b::bpf_map_info::default();
    let mut size = size_of::<b::bpf_map_info>() as u32;
    check(
        unsafe {
            b::bpf_obj_get_info_by_fd(fd, (&mut meta as *mut b::bpf_map_info).cast(), &mut size)
        },
        "identify private hash control",
    )?;
    let start = mono();
    let end = start + 2_000_000_000;
    arm(obj, g, start, end, meta.id, 1)?;
    let key = 19u32;
    let mut value = 37u32;
    let k = (&key as *const u32).cast();
    let v = (&mut value as *mut u32).cast();
    let ret = unsafe {
        [
            b::bpf_map_lookup_elem(fd, k, v),
            b::bpf_map_update_elem(fd, k, v, 1),
            b::bpf_map_update_elem(fd, k, v, 1),
            b::bpf_map_lookup_elem(fd, k, v),
            b::bpf_map_delete_elem(fd, k),
            b::bpf_map_delete_elem(fd, k),
        ]
    };
    ensure!(
        ret == [-libc::ENOENT, 0, -libc::EEXIST, 0, 0, -libc::ENOENT],
        "unexpected syscall hash control: {ret:?}"
    );
    arm(obj, g, start, end, meta.id, 2)?;
    ensure!(
        test_run(obj.program_fd("check_endpoints")?)? == 1,
        "private BPF control returned an unexpected result"
    );
    g.close(obj)?;
    let mut paths = json!({});
    for (phase, label) in [(1u32, "syscall"), (2, "bpf_socket_filter")] {
        ensure!(
            obj.count("gaps", phase)? == 0,
            "private {label} calibration lost counts"
        );
        let rows = counts(obj, phase)?;
        let mut ops = vec![];
        for (op, expected) in [
            ("lookup", [0, 1]),
            ("lookup_wrapper", [8194, 8195]),
            ("update", [2, 2 + libc::EEXIST as u32]),
            ("delete", [4098, 4098 + libc::ENOENT as u32]),
        ] {
            let observed: Vec<_> = rows
                .iter()
                .filter(|r| r["operation"] == op)
                .cloned()
                .collect();
            if observed.is_empty() && op.starts_with("lookup") {
                continue;
            }
            ensure!(
                observed == [outcome(expected[0], 0, 1)?, outcome(expected[1], 0, 1)?],
                "unexpected private {label} {op} counters"
            );
            ops.push(op);
        }
        ensure!(
            ops.iter().any(|s| s.starts_with("lookup")),
            "neither lookup function was reached during {label} control"
        );
        paths[label] = json!(ops);
    }
    Ok(paths)
}
pub(super) fn record(a: &crate::args::Args) -> Result<i32> {
    let span = window(a)?;
    let bins = Bins::from_args(a, span)?;
    let (_fd, i) = target(a)?;
    ensure!(
        i.type_ == 1,
        "Kernel hash returns require an ordinary hash map."
    );
    let mut obj = Object::open(if bins.is_some() { SERIES } else { SINGLE })?;
    obj.load()?;
    obj.attach(&["hash_search", "hash_wrapper", "hash_update", "hash_delete"])?;
    if let Some(b) = &bins {
        b.configure(&obj)?;
    }
    let mut g = Gate::new("window");
    let paths = calibrate(&obj, &mut g)?;
    let node = host()?;
    let wall = stamp();
    let start = mono();
    let end = start + span;
    arm(&obj, &mut g, start, end, i.id, 3)?;
    let mut ready = json!({"record":"ready","schema":"bpf-map-monitor/hash-endpoints/v1","source":"Linux ordinary hash backend returns, across execution contexts","map":map_json(&i),"node":node["node"],"boot_id":node["boot_id"],"machine_id":node["machine_id"],"started_at":wall,"monotonic_ns":start,"duration_seconds":span as f64/1e9,"hooks":{"lookup":"__htab_map_lookup_elem","lookup_wrapper":"htab_map_lookup_elem","update":"htab_map_update_elem","delete":"htab_map_delete_elem"},"checked_paths":paths,"observer_holds_map_fd":true,"scope":"Returns of four ordinary hash functions across callers. The two lookup functions may nest. Caller identities, value-pointer accesses, other functions and suppressed hooks are outside this source."});
    if let Some(p) = &bins {
        ready["time_bucket"] = p.header();
    }
    let mut stream = Stream::begin(a, &ready)?;
    while mono() < end && !stream.stopped() {
        thread::sleep(Duration::from_nanos(
            end.saturating_sub(mono()).min(50_000_000),
        ));
    }
    let mut error = g.close(&obj).err().map(|e| e.to_string());
    let finish = mono().min(end);
    obj.detach();
    let rows = counts(&obj, 3)
        .map_err(|e| {
            error.get_or_insert_with(|| e.to_string());
        })
        .ok();
    let gaps = obj
        .count("gaps", 3)
        .map_err(|e| {
            error.get_or_insert_with(|| e.to_string());
        })
        .ok();
    let series = bins
        .as_ref()
        .map(|p| p.read(&obj, start, finish, outcome))
        .transpose()
        .map_err(|e| {
            error.get_or_insert_with(|| e.to_string());
        })
        .ok()
        .flatten();
    let mut end = json!({"record":"end","monotonic_ns":finish,"finished_at":finish_at(&wall,start,finish)?,"reason":if error.is_some(){"error"}else if finish<end{"stopped"}else{"duration"},"error":error,"counts":rows,"counter_gaps":gaps});
    if bins.is_some() {
        end["time_buckets"] = series.unwrap_or(Value::Null);
    }
    stream.row(&end)?;
    stream.finish(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_returns_are_classified_per_hook_without_exposing_kernel_pointers() {
        let a = outcome(1, 0, 8).unwrap();
        let b = outcome(8194, 0, 4).unwrap();
        assert_eq!(a["operation"], "lookup");
        assert_eq!(a["outcome"], "found");
        assert!(a["result"].is_null());
        assert_eq!(b["operation"], "lookup_wrapper");
        assert_eq!(b["outcome"], "missing");
        assert_eq!(
            outcome(4098 + libc::ENOENT as u32, 0, 2).unwrap()["result"],
            -libc::ENOENT
        );
        assert!(outcome(8196, 0, 2).is_err());
    }
}
