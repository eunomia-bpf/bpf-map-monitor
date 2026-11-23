use super::{linux::*, stream::Stream};
use anyhow::{ensure, Result};
use libbpf_sys as b;
use serde_json::{json, Value};
use std::{fs, os::fd::AsRawFd, ptr};

const SINGLE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/operations.bpf.o"));
const SERIES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/operations_series.bpf.o"));
const CONSUME: [(u32, &str, &str); 3] = [
    (1, "consume_hash", "htab_map_lookup_and_delete_elem"),
    (22, "consume_queue", "queue_map_pop_elem"),
    (23, "consume_stack", "stack_map_pop_elem"),
];
fn op(n: u32) -> Result<&'static str> {
    match n {
        1 => Ok("lookup"),
        2 => Ok("update"),
        3 => Ok("delete"),
        21 => Ok("lookup_and_delete"),
        26 => Ok("update_batch"),
        27 => Ok("delete_batch"),
        _ => anyhow::bail!("unknown BPF command {n}"),
    }
}
fn outcome(cmd: u32, result: i32, count: u64) -> Result<Value> {
    Ok(
        json!({"operation":op(cmd)?,"result":result,"errno":result.saturating_neg().max(0),"count":count}),
    )
}
fn decode(b: &[u8]) -> Result<Value> {
    let key_size = u32_at(b, 36) as usize;
    let flags = u32_at(b, 48);
    let result = u32_at(b, 32) as i32;
    ensure!(
        key_size <= 16 && flags & !3 == 0 && u32_at(b, 20) > 0 && u64_at(b, 0) >= u64_at(b, 8),
        "malformed operation event"
    );
    Ok(
        json!({"record":"event","id":u32_at(b,20),"operation":op(u32_at(b,16))?,"result":result,"errno":(-i64::from(result)).max(0),
        "task_pid":u32_at(b,24),"task_tid":u32_at(b,28),"task_comm":safe_name(&b[56..72]),"monotonic_ns":u64_at(b,0),"dispatch_ns":u64_at(b,8),
        "key_hex":(key_size>0).then(||hex(&b[72..72+key_size])),"batch_requested":(flags&1!=0).then(||u32_at(b,40)),"batch_returned":(flags&2!=0).then(||u32_at(b,44))}),
    )
}
struct Settings {
    target: u32,
    key: u32,
    mode: u32,
    success: u32,
    failure: u32,
    tid: u32,
    consume: bool,
}
impl Settings {
    fn arm(&self, g: &mut Gate, o: &Object, start: u64, end: u64) -> Result<()> {
        let mut wire = [0u64.to_ne_bytes(), end.to_ne_bytes()].concat();
        for v in [
            self.target,
            self.key,
            self.mode,
            self.success,
            self.failure,
            self.tid,
            u32::from(self.consume),
            0,
        ] {
            wire.extend(v.to_ne_bytes());
        }
        g.open(o, wire, start)
    }
    fn calibration(id: u32, consume: bool) -> Self {
        Self {
            target: id,
            key: if consume { 0 } else { 4 },
            mode: 2,
            success: 32,
            failure: 32,
            tid: tid(),
            consume,
        }
    }
}
fn verify_events(r: &mut Ring, deadline: u64, id: u32, expected: &[(u32, i32)]) -> Result<()> {
    let mut got = vec![];
    while got.len() < expected.len() && mono() < deadline {
        for raw in r.poll(25)? {
            ensure!(
                u32_at(&raw, 20) == id && u32_at(&raw, 28) == tid(),
                "private control observed another map or task"
            );
            got.push((u32_at(&raw, 16), u32_at(&raw, 32) as i32));
        }
    }
    ensure!(
        got == expected,
        "Private syscall control expected {expected:?}, observed {got:?}."
    );
    Ok(())
}
fn verify(
    obj: &Object,
    ring: &mut Ring,
    g: &mut Gate,
    batch: bool,
    del: bool,
    consume: Option<u32>,
) -> Result<()> {
    let map = private_map(1, "mapmon_op_test", 4, 4, 4, None)?;
    let id = info(&map)?.id;
    let start = mono();
    let deadline = start + 1_500_000_000;
    Settings::calibration(id, false).arm(g, obj, start, deadline)?;
    let key = 29u32;
    let mut value = 17u32;
    let k = (&key as *const u32).cast();
    let val = (&mut value as *mut u32).cast();
    let fd = map.as_raw_fd();
    let mut expected = vec![(1, -libc::ENOENT), (2, 0), (1, 0)];
    unsafe {
        ensure!(
            b::bpf_map_lookup_elem(fd, k, val) == -libc::ENOENT,
            "private control must start empty"
        );
        check(b::bpf_map_update_elem(fd, k, val, 0), "insert private key")?;
        check(b::bpf_map_lookup_elem(fd, k, val), "read private key")?;
        if del {
            check(b::bpf_map_delete_elem(fd, k), "delete private key")?;
            ensure!(
                b::bpf_map_delete_elem(fd, k) == -libc::ENOENT,
                "empty delete must return ENOENT"
            );
            expected.extend([(3, 0), (3, -libc::ENOENT)]);
        }
        if batch {
            let mut n = 1u32;
            check(
                b::bpf_map_update_batch(fd, k.cast_mut(), val, &mut n, ptr::null()),
                "update private batch",
            )?;
            n = 1;
            check(
                b::bpf_map_delete_batch(fd, k.cast_mut(), &mut n, ptr::null()),
                "delete private batch",
            )?;
            expected.extend([(26, 0), (27, 0)]);
        }
    }
    verify_events(ring, deadline, id, &expected)?;
    g.close(obj)?;
    if let Some(ty) = consume {
        ensure!(
            fs::read_to_string("/proc/sys/kernel/perf_event_max_stack")?
                .trim()
                .parse::<u32>()?
                >= 24,
            "stack depth is too short to qualify lookup-and-delete"
        );
        let key_s = if ty == 1 { 4 } else { 0 };
        let k = if key_s == 4 { k } else { ptr::null() };
        let m1 = private_map(ty, "mapmon_consume", key_s, 4, 4, None)?;
        let m2 = private_map(ty, "mapmon_consume", key_s, 4, 4, None)?;
        for m in [&m1, &m2] {
            check(
                unsafe { b::bpf_map_update_elem(m.as_raw_fd(), k, val, 0) },
                "seed private consume map",
            )?;
        }
        let id = info(&m1)?.id;
        let start = mono();
        let deadline = start + 1_500_000_000;
        Settings::calibration(id, true).arm(g, obj, start, deadline)?;
        for (map, ret) in [(&m1, 0), (&m2, 0), (&m1, -libc::ENOENT)] {
            ensure!(
                unsafe { b::bpf_map_lookup_and_delete_elem(map.as_raw_fd(), k, val) } == ret,
                "unexpected private consume result"
            );
        }
        verify_events(ring, deadline, id, &[(21, 0), (21, -libc::ENOENT)])?;
        g.close(obj)?;
    }
    Ok(())
}
struct Source {
    obj: Object,
    ring: Ring,
    gate: Gate,
    batch: bool,
    delete: bool,
    consume: Option<&'static str>,
    reasons: [Option<String>; 3],
}
fn open(code: &'static [u8], ty: u32) -> Result<Source> {
    let mut failed: [Option<String>; 3] = Default::default();
    let choices = if ty == 1 {
        vec![(true, true), (true, false), (false, true), (false, false)]
    } else {
        vec![(true, false), (false, false)]
    };
    let consume = CONSUME.into_iter().find(|x| x.0 == ty);
    for (batch, delete) in choices {
        for selected in consume.into_iter().map(Some).chain(std::iter::once(None)) {
            let attempt = (|| -> Result<(Object, Ring, Gate)> {
                let mut obj = Object::open(code)?;
                let mut names = vec!["op_exit", "dispatched_lookup", "dispatched_update"];
                for (name, enable) in [
                    ("dispatched_delete", delete),
                    ("dispatched_updates", batch),
                    ("dispatched_deletes", batch),
                ] {
                    if enable {
                        names.push(name);
                    } else {
                        obj.enable(name, false)?;
                    }
                }
                for (_, name, _) in CONSUME {
                    if selected.is_some_and(|(_, n, _)| n == name) {
                        names.push(name);
                    } else {
                        obj.enable(name, false)?;
                    }
                }
                names.push("op_enter");
                obj.load()?;
                let mut ring = Ring::new(&obj, "records", 88)?;
                obj.attach(&names)?;
                let mut g = Gate::new("settings");
                verify(
                    &obj,
                    &mut ring,
                    &mut g,
                    batch,
                    delete,
                    selected.map(|x| x.0),
                )?;
                Ok((obj, ring, g))
            })();
            match attempt {
                Ok((obj, ring, gate)) => {
                    return Ok(Source {
                        obj,
                        ring,
                        gate,
                        batch,
                        delete,
                        consume: selected.map(|x| x.2),
                        reasons: failed,
                    })
                }
                Err(e) => {
                    if batch {
                        failed[0] = Some(e.to_string());
                    }
                    if delete {
                        failed[1] = Some(e.to_string());
                    }
                    if selected.is_some() {
                        failed[2] = Some(e.to_string());
                    }
                    if !batch && !delete && selected.is_none() {
                        return Err(e);
                    }
                }
            }
        }
    }
    unreachable!()
}
pub(super) fn record(a: &crate::args::Args, stats: bool) -> Result<i32> {
    let span = window(a)?;
    let bins = Bins::from_args(a, span)?;
    let (_fd, i) = target(a)?;
    let mut s = open(if bins.is_some() { SERIES } else { SINGLE }, i.type_)?;
    if let Some(b) = &bins {
        b.configure(&s.obj)?;
    }
    let limit = a.get("event_limit").unwrap_or("4096").parse::<u32>()?;
    ensure!((1..=4096).contains(&limit), "event limit must be 1..4096");
    let key = i
        .key_size
        .min(a.get("key_bytes").unwrap_or("0").parse::<u32>()?);
    ensure!(key <= 16, "at most 16 leading key bytes");
    let fail = if stats { 0 } else { (limit / 8).clamp(1, 128) };
    let success = if stats { 0 } else { limit - fail };
    let base: [u64; 6] = map_metrics(&s.obj, "metrics")?;
    let malformed = s.ring.malformed();
    let node = host()?;
    let wall = stamp();
    let start = mono();
    let deadline = start + span;
    Settings {
        target: i.id,
        key,
        mode: (!stats) as u32,
        success,
        failure: fail,
        tid: 0,
        consume: s.consume.is_some(),
    }
    .arm(&mut s.gate, &s.obj, start, deadline)?;
    let mut ops = vec!["lookup", "update"];
    let mut hooks = vec!["bpf_map_copy_value", "bpf_map_update_value"];
    if s.delete {
        ops.push("delete");
        hooks.push("htab_map_delete_elem");
    }
    if s.batch {
        ops.extend(["update_batch", "delete_batch"]);
        hooks.extend(["generic_map_update_batch", "generic_map_delete_batch"]);
    }
    if let Some(h) = s.consume {
        hooks.push(h);
        ops.push("lookup_and_delete");
    }
    let mut ready = json!({"record":"ready","schema":"bpf-map-monitor/map-operations/v2","source":"Linux userspace bpf() syscall dispatch and return","map":map_json(&i),"node":node["node"],"boot_id":node["boot_id"],"machine_id":node["machine_id"],"started_at":wall,"monotonic_ns":start,"duration_seconds":span as f64/1e9,"mode":if stats{"stats"}else{"events"},"key_bytes":key,"event_limit":limit,"success_limit":success,"failure_reserve":fail,"supported_operations":ops,"consume_hook":s.consume,"consume_unavailable":s.consume.is_none().then(||s.reasons[2].as_deref().unwrap_or("No qualified consume hook for this map type.")),"consume_control":s.consume.map(|_|json!({"success":0,"empty":-libc::ENOENT,"neighbor_events":0})),"batch_unavailable":(!s.batch).then(||s.reasons[0].as_deref().unwrap_or("Host self-check failed.")),"delete_unavailable":(!s.delete).then(||s.reasons[1].as_deref().unwrap_or("Single deletion proof requires an ordinary hash map.")),"observer_holds_map_fd":true,"self_check":"private hash map with known operations and returns","scope":"Userspace bpf() requests dispatched to this held map at qualified hooks and returned during the window. Errors before dispatch, program helpers, direct stores and mmap are outside this source.","hooks":hooks,"delete_stack_proof":s.delete.then_some("Exact complete direct syscall kernel stack calibrated on this host and ABI."),"batch_counts":"Requested and returned are request count fields. An early failure can leave the returned count unchanged. Totals count batch requests."});
    if let Some(plan) = &bins {
        ready["time_bucket"] = plan.header();
    }
    let mut out = Stream::begin(a, &ready)?;
    let mut events = 0u64;
    let mut error = None;
    let mut poll = |s: &mut Source, ms: i32, out: &mut Stream| -> Result<usize> {
        let rows = s.ring.poll(ms)?;
        let n = rows.len();
        for raw in rows {
            out.row(&decode(&raw)?)?;
            events += 1;
        }
        Ok(n)
    };
    while mono() < deadline && !out.stopped() {
        let ms = (deadline.saturating_sub(mono()) / 1_000_000).min(50) as i32;
        if let Err(e) = poll(&mut s, ms, &mut out) {
            error = Some(e.to_string());
            break;
        }
    }
    if let Err(e) = s.gate.close(&s.obj) {
        error.get_or_insert_with(|| e.to_string());
    }
    let end = mono().min(deadline);
    s.obj.detach();
    loop {
        match poll(&mut s, 0, &mut out) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => {
                error.get_or_insert_with(|| e.to_string());
                break;
            }
        }
    }
    let counts = (|| -> Result<Vec<Value>> {
        let mut rows = vec![];
        for (k, n) in s.obj.counts("totals", 8, 512)? {
            rows.push(outcome(u32_at(&k, 0), u32_at(&k, 4) as i32, n)?);
        }
        sort_counts(&mut rows);
        Ok(rows)
    })();
    let counts = counts
        .map_err(|e| {
            error.get_or_insert_with(|| e.to_string());
        })
        .ok();
    let metrics = map_metrics::<6>(&s.obj, "metrics")
        .map_err(|e| {
            error.get_or_insert_with(|| e.to_string());
        })
        .ok();
    let delta = |idx: usize| metrics.map(|x| x[idx].saturating_sub(base[idx]));
    let drops = delta(0).map(|v| v + s.ring.malformed() - malformed);
    let series = bins
        .as_ref()
        .map(|p| p.read(&s.obj, start, end, outcome))
        .transpose()
        .map_err(|e| {
            error.get_or_insert_with(|| e.to_string());
        })
        .ok()
        .flatten();
    let lost = if error.is_none() && [1, 4, 5].iter().all(|&i| delta(i) == Some(0)) {
        drops
    } else {
        None
    };
    let reason = if error.is_some() {
        "error"
    } else if end < deadline {
        "stopped"
    } else {
        "duration"
    };
    let mut final_row = json!({"record":"end","reason":reason,"error":error,"finished_at":finish_at(&wall,start,end)?,"monotonic_ns":end,"events":events,"counts":counts,"lost":lost,"output_drops":drops,"delete_stack_misses":delta(4),"consume_stack_misses":delta(5),"tracking_gaps":delta(1),"stats_drops":delta(2),"omitted":delta(3)});
    if bins.is_some() {
        final_row["time_buckets"] = series.unwrap_or(Value::Null);
    }
    out.row(&final_row)?;
    out.finish(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returned_batch_fields_are_independent_from_key_capture() {
        let mut raw = [0u8; 88];
        for (offset, n) in [(16, 26), (20, 11), (40, 5), (44, 3), (48, 1)] {
            raw[offset..offset + 4].copy_from_slice(&u32::to_ne_bytes(n));
        }
        let event = decode(&raw).unwrap();
        assert_eq!(event["operation"], "update_batch");
        assert_eq!(event["batch_requested"], 5);
        assert!(event["batch_returned"].is_null());
        assert!(event["key_hex"].is_null());
        raw[48..52].copy_from_slice(&3u32.to_ne_bytes());
        assert_eq!(decode(&raw).unwrap()["batch_returned"], 3);
        raw[36..40].copy_from_slice(&17u32.to_ne_bytes());
        assert!(decode(&raw).is_err());
    }
}
