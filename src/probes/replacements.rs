use super::{linux::*, stream::Stream};
use anyhow::{ensure, Context, Result};
use libbpf_sys as b;
use serde_json::{json, Value};
use std::{
    ffi::{CStr, CString},
    os::fd::AsRawFd,
    ptr::NonNull,
};
const CODE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/slot_publish.bpf.o"));
const SIGNATURES: [(&str, &[&str]); 4] = [
    (
        "bpf_fd_array_map_update_elem",
        &["s32", "bpf_map*", "file*", "void*", "void*", "u64"],
    ),
    ("fd_array_map_delete_elem", &["s64", "bpf_map*", "void*"]),
    ("bpf_map_fd_get_ptr", &["void*", "bpf_map*", "file*", "s32"]),
    ("bpf_map_fd_put_ptr", &["void", "bpf_map*", "void*", "bool"]),
];
struct Btf(NonNull<b::btf>);
impl Drop for Btf {
    fn drop(&mut self) {
        unsafe { b::btf__free(self.0.as_ptr()) }
    }
}
impl Btf {
    fn node(&self, id: u32) -> Result<NonNull<u32>> {
        NonNull::new(
            unsafe { b::btf__type_by_id(self.0.as_ptr(), id) }
                .cast_mut()
                .cast(),
        )
        .context("unresolved kernel BTF type")
    }
    fn shape(&self, id: u32, depth: u32) -> Result<String> {
        ensure!(depth < 20, "too many BTF type modifiers");
        if id == 0 {
            return Ok("void".into());
        }
        let p = self.node(id)?.as_ptr();
        // libbpf validates each variable-length BTF record. Read payload only after its kind is known.
        unsafe {
            match (*p.add(1) >> 24) & 31 {
                8 | 9 | 10 | 11 | 18 => self.shape(*p.add(2), depth + 1),
                2 => Ok(self.shape(*p.add(2), depth + 1)? + "*"),
                4 => {
                    let n = b::btf__name_by_offset(self.0.as_ptr(), *p);
                    ensure!(!n.is_null(), "kernel BTF name missing");
                    Ok(CStr::from_ptr(n).to_string_lossy().into_owned())
                }
                1 => {
                    let e = *p.add(3);
                    Ok(if (e >> 24) & 4 != 0 {
                        "bool".into()
                    } else {
                        format!("{}{}", if (e >> 24) & 1 != 0 { "s" } else { "u" }, e & 255)
                    })
                }
                k => Ok(format!("kind-{k}")),
            }
        }
    }
    fn qualify() -> Result<()> {
        let btf = Self(super::linux::pointer(
            unsafe { b::btf__load_vmlinux_btf() },
            "load running kernel BTF",
        )?);
        for (name, expected) in SIGNATURES {
            let id = check(
                unsafe {
                    b::btf__find_by_name_kind(btf.0.as_ptr(), CString::new(name)?.as_ptr(), 12)
                },
                name,
            )?;
            let f = btf.node(id as u32)?.as_ptr();
            let proto = btf.node(unsafe { *f.add(2) })?.as_ptr();
            let meta = unsafe { *proto.add(1) };
            ensure!(
                (meta >> 24) & 31 == 13 && (meta & 0xffff) as usize + 1 == expected.len(),
                "incompatible kernel prototype for {name}"
            );
            for (arg, &shape) in expected.iter().enumerate() {
                let offset = if arg == 0 { 2 } else { 2 + 2 * arg };
                ensure!(
                    btf.shape(unsafe { *proto.add(offset) }, 0)? == shape,
                    "incompatible kernel parameter {arg} for {name}"
                );
            }
        }
        Ok(())
    }
}
fn arm(
    g: &mut Gate,
    obj: &Object,
    start: u64,
    end: u64,
    id: u32,
    slot: u32,
    limit: u64,
) -> Result<()> {
    let mut w = [0u64.to_ne_bytes(), end.to_ne_bytes()].concat();
    w.extend(id.to_ne_bytes());
    w.extend(slot.to_ne_bytes());
    w.extend(limit.to_ne_bytes());
    g.open(obj, w, start)
}
fn decode(raw: &[u8]) -> Result<Value> {
    let task = u64_at(raw, 0);
    let start = u64_at(raw, 8);
    let end = u64_at(raw, 16);
    let id = u32_at(raw, 24);
    let slot = u32_at(raw, 28);
    let op = u32_at(raw, 32);
    let new = u32_at(raw, 36);
    let old = u32_at(raw, 40);
    let result = u32_at(raw, 44) as i32;
    let valid = u32_at(raw, 48) == 0;
    ensure!(
        (1..=2).contains(&op)
            && end >= start
            && id > 0
            && u32_at(raw, 52) == 0
            && (-4095..=0).contains(&result),
        "invalid publication event"
    );
    let old_state = if result < 0 {
        "unchanged"
    } else if valid && old > 0 {
        "object"
    } else {
        "unknown"
    };
    let new_state = if result < 0 {
        "unchanged"
    } else if op == 2 {
        "empty"
    } else if valid && new > 0 {
        "object"
    } else {
        "unknown"
    };
    Ok(
        json!({"record":"event","id":id,"slot":slot,"operation":if op==1{"update"}else{"delete"},"key_hex":hex(&slot.to_ne_bytes()),"result":result,"errno":-result,
        "task_pid":task>>32,"task_tid":task as u32,"task_comm":safe_name(&raw[56..72]),"dispatch_ns":start,"monotonic_ns":end,
        "old_state":old_state,"new_state":new_state,"old_id":(old_state=="object").then_some(old),"new_id":(new_state=="object").then_some(new)}),
    )
}
fn calibrate(obj: &Object, g: &mut Gate, r: &mut Ring) -> Result<()> {
    let m1 = private_map(2, "mm_slot_a", 4, 4, 1, None)?;
    let m2 = private_map(2, "mm_slot_b", 4, 4, 1, None)?;
    let outer = private_map(12, "mm_slot_outer", 4, 4, 1, Some(m1.as_raw_fd()))?;
    let a = info(&m1)?.id;
    let b = info(&m2)?.id;
    let id = info(&outer)?.id;
    let zero = 0u32;
    let k = (&zero as *const u32).cast();
    let update = |fd: i32| {
        check(
            unsafe { b::bpf_map_update_elem(outer.as_raw_fd(), k, (&fd as *const i32).cast(), 0) },
            "publish private slot",
        )
    };
    update(m1.as_raw_fd())?;
    let start = mono();
    let deadline = start + 1_500_000_000;
    arm(g, obj, start, deadline, id, 0, 64)?;
    update(m2.as_raw_fd())?;
    update(m2.as_raw_fd())?;
    check(
        unsafe { b::bpf_map_delete_elem(outer.as_raw_fd(), k) },
        "clear private slot",
    )?;
    ensure!(
        unsafe { b::bpf_map_delete_elem(outer.as_raw_fd(), k) } == -libc::ENOENT,
        "expected ENOENT for empty private slot"
    );
    let mut seen = vec![];
    while seen.len() < 4 && mono() < deadline {
        for raw in r.poll(25)? {
            let e = decode(&raw)?;
            ensure!(
                e["id"] == id && e["slot"] == 0,
                "foreign slot in calibration"
            );
            seen.push(json!([
                e["operation"],
                e["result"],
                e["old_id"],
                e["new_id"]
            ]));
        }
    }
    g.close(obj)?;
    ensure!(
        json!(seen)
            == json!([
                ["update", 0, a, b],
                ["update", 0, b, b],
                ["delete", 0, b, null],
                ["delete", -libc::ENOENT, null, null]
            ]),
        "private replacement, republication, removal or failure did not match"
    );
    Ok(())
}
pub(super) fn record(a: &crate::args::Args) -> Result<i32> {
    let span = window(a)?;
    let (_fd, i) = target(a)?;
    let slot = a
        .get("index")
        .or_else(|| a.get("slot"))
        .unwrap_or("0")
        .parse::<u32>()?;
    ensure!(
        i.type_ == 12 && i.key_size == 4 && i.value_size == 4,
        "Slot replacements require an array_of_maps."
    );
    ensure!(slot < i.max_entries, "Index outside selected map capacity.");
    ensure!(
        a.get("key_bytes").unwrap_or("0") == "0",
        "--key-bytes requires the syscall source"
    );
    let limit = a.get("event_limit").unwrap_or("4096").parse::<u64>()?;
    ensure!((1..=4096).contains(&limit), "event limit must be 1..4096");
    Btf::qualify()?;
    let mut obj = Object::open(CODE)?;
    obj.load()?;
    let mut ring = Ring::new(&obj, "records", 72)?;
    obj.attach(&[
        "slot_resolve",
        "slot_release",
        "slot_update_out",
        "slot_delete_out",
        "slot_update_in",
        "slot_delete_in",
    ])?;
    let mut gate = Gate::new("settings");
    calibrate(&obj, &mut gate, &mut ring)?;
    let base = map_metrics::<6>(&obj, "metrics")?;
    let malformed = ring.malformed();
    let node = host()?;
    let wall = stamp();
    let start = mono();
    let deadline = start + span;
    arm(
        &mut gate,
        &obj,
        start,
        deadline,
        i.id,
        slot,
        base[1] + limit,
    )?;
    let mut out = Stream::begin(
        a,
        &json!({"record":"ready","schema":"bpf-map-monitor/slot-publications/v1","source":"Linux array-of-maps slot publication","scope":"Completed updates and deletions of the selected reference in this array slot. Writes to entries inside either inner map are outside this source. The task is the executing context. Delivery order may differ from publication order.","mode":"events","map":map_json(&i),"slot":slot,"event_limit":limit,"supported_operations":["update","delete"],"node":node["node"],"boot_id":node["boot_id"],"machine_id":node["machine_id"],"started_at":wall,"monotonic_ns":start,"duration_seconds":span as f64/1e9,"observer_holds_map_fd":true,"hooks":SIGNATURES.map(|x|x.0),"self_check":"Private slot replacement, republication, removal and failure."}),
    )?;
    let mut events = 0u64;
    let mut cut = None;
    let mut reason = "duration";
    let mut failure = None;
    let poll = |ring: &mut Ring, ms: i32, out: &mut Stream, events: &mut u64| -> Result<usize> {
        let batch = ring.poll(ms)?;
        let n = batch.len();
        for wire in batch {
            let row = decode(&wire)?;
            ensure!(
                row["id"] == i.id
                    && row["slot"] == slot
                    && (start..deadline).contains(&u64_at(&wire, 8))
                    && *events < limit,
                "publication outside selected window"
            );
            out.row(&row)?;
            *events += 1;
        }
        Ok(n)
    };
    let settled = (|| -> Result<[u64; 6]> {
        while mono() < deadline && !out.stopped() {
            poll(
                &mut ring,
                (deadline.saturating_sub(mono()) / 1_000_000).min(50) as i32,
                &mut out,
                &mut events,
            )?;
        }
        if out.stopped() {
            reason = "stopped";
        }
        gate.close(&obj)?;
        cut = Some(mono().min(deadline));
        let grace = mono() + 150_000_000;
        while mono() < grace
            && obj.count("metrics", 0)? - base[0] != obj.count("metrics", 1)? - base[1]
        {
            poll(&mut ring, 5, &mut out, &mut events)?;
        }
        obj.write("settings", &0u32.to_ne_bytes(), &[0; 32])?;
        obj.detach();
        while poll(&mut ring, 0, &mut out, &mut events)? > 0 {}
        let count = map_metrics::<6>(&obj, "metrics")?;
        let d = std::array::from_fn(|idx| count[idx] - base[idx]);
        ensure!(
            ring.malformed() == malformed && d[0] >= d[1] && d[1] == events + d[2] + d[5],
            "publication counters disagree with retained events"
        );
        Ok(d)
    })()
    .map_err(|e| {
        reason = "error";
        failure = Some(e.to_string());
    })
    .ok();
    let end = mono();
    let delta = |i: usize| settled.map(|d| d[i]);
    out.row(&json!({"record":"end","reason":reason,"error":failure,"events":events,"observed":delta(1),"lost":delta(2),"tracking_gaps":delta(3),"in_flight":settled.map(|d|d[0]-d[1]),"read_errors":delta(4),"omitted":delta(5),"monotonic_ns":end,"admission_end_ns":cut,"finished_at":finish_at(&wall,start,end)?}))?;
    out.finish(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_old_identity_is_unknown_and_failed_exchange_changes_neither_side() {
        let mut raw = [0; 72];
        for (offset, n) in [(24, 19u32), (32, 1), (36, 21)] {
            raw[offset..offset + 4].copy_from_slice(&n.to_ne_bytes());
        }
        let event = decode(&raw).unwrap();
        assert_eq!(event["old_state"], "unknown");
        assert_eq!(event["new_id"], 21);
        raw[44..48].copy_from_slice(&(-libc::ENOENT).to_ne_bytes());
        let failed = decode(&raw).unwrap();
        assert_eq!(failed["old_state"], "unchanged");
        assert_eq!(failed["new_state"], "unchanged");
        assert!(failed["new_id"].is_null());
    }
}
