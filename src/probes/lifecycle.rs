use super::{linux::*, stream::Stream};
use anyhow::{ensure, Result};
use serde_json::{json, Value};

const CODE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/lifecycle.bpf.o"));
const LIMIT: u64 = 8192;
fn decode(raw: &[u8]) -> Result<Value> {
    let action = match u32_at(raw, 8) {
        1 => "created",
        2 => "retiring",
        _ => anyhow::bail!("unknown map lifecycle action"),
    };
    ensure!(u32_at(raw, 12) > 0, "missing lifecycle map ID");
    Ok(
        json!({"record":"event","action":action,"id":u32_at(raw,12),"name":safe_name(&raw[40..56]),
              "type":type_name(u32_at(raw,16)),"max_entries":u32_at(raw,20),"key_size":u32_at(raw,24),
              "value_size":u32_at(raw,28),"monotonic_ns":u64_at(raw,0),"task_pid":u32_at(raw,32),
              "task_tid":u32_at(raw,36),"task_comm":safe_name(&raw[56..72])}),
    )
}
fn arm(gate: &mut Gate, obj: &Object, start: u64, end: u64, tid: u32) -> Result<()> {
    gate.open(
        obj,
        [
            0u64.to_ne_bytes(),
            end.to_ne_bytes(),
            (tid as u64).to_ne_bytes(),
        ]
        .concat(),
        start,
    )
}
fn verify(obj: &Object, gate: &mut Gate, ring: &mut Ring) -> Result<()> {
    let start = mono();
    let deadline = start + 1_000_000_000;
    arm(gate, obj, start, deadline, tid())?;
    let id = {
        let fd = private_map(2, "mapmon_probe", 4, 4, 1, None)?;
        info(&fd)?.id
    };
    let mut seen = 0;
    while mono() < deadline && seen != 3 {
        for raw in ring.poll(25)? {
            if u32_at(&raw, 12) == id && safe_name(&raw[40..56]) == "mapmon_probe" {
                seen |= match u32_at(&raw, 8) {
                    1 => 1,
                    2 => 2,
                    _ => 0,
                };
            }
        }
    }
    gate.close(obj)?;
    ensure!(seen==3,"Lifecycle self-check did not observe both creation and deferred release of its private array.");
    while !ring.poll(0)?.is_empty() {}
    Ok(())
}
pub(super) fn record(a: &crate::args::Args) -> Result<i32> {
    let span = window(a)?;
    let mut obj = Object::open(CODE)?;
    obj.load()?;
    let mut ring = Ring::new(&obj, "objects", 72)?;
    obj.attach(&["fd_map", "retired", "create_exit", "create_enter"])?;
    let mut gate = Gate::new("settings");
    verify(&obj, &mut gate, &mut ring)?;
    let baseline = [
        obj.count("losses", 0)? + ring.malformed(),
        obj.count("losses", 1)?,
    ];
    let node = host()?;
    let wall = stamp();
    let start = mono();
    let deadline = start + span;
    arm(&mut gate, &obj, start, deadline, 0)?;
    let ready = json!({"record":"ready","schema":"bpf-map-monitor/map-lifecycle/v1","source":"Linux bpf() map creation and deferred map free",
        "started_at":wall,"monotonic_ns":start,"node":node["node"],"boot_id":node["boot_id"],"machine_id":node["machine_id"],
        "self_check":"observed syscall creation and later deferred free of a private array","duration_seconds":span as f64/1e9,"event_limit":LIMIT,
        "scope":"Successful userspace BPF_MAP_CREATE and deferred final free of those observed instances. The task is the execution context.",
        "ring_bytes":262144,"loss_scope":"Source-detected output loss. Tracking gaps make the total unknown."});
    let mut out = Stream::begin(a, &ready)?;
    let mut kept = 0u64;
    let mut omitted = 0u64;
    let mut retain =
        |batch: Vec<Vec<u8>>, end: u64, out: &mut Stream, kept: &mut u64| -> Result<()> {
            for raw in batch {
                if (start..end).contains(&u64_at(&raw, 0)) {
                    if *kept == LIMIT {
                        omitted += 1;
                    } else {
                        out.row(&decode(&raw)?)?;
                        *kept += 1;
                    }
                }
            }
            Ok(())
        };
    let mut error = None;
    let mut reason = "duration";
    while mono() < deadline {
        if out.stopped() {
            reason = "stopped";
            break;
        }
        let ms = (deadline.saturating_sub(mono()) / 1_000_000).min(50) as i32;
        if let Err(e) = ring
            .poll(ms)
            .and_then(|rows| retain(rows, deadline, &mut out, &mut kept))
        {
            error = Some(e.to_string());
            break;
        }
        if kept >= LIMIT {
            reason = "limit";
            break;
        }
    }
    let end = mono().min(deadline);
    obj.detach();
    let drained = (|| -> Result<()> {
        loop {
            let batch = ring.poll(0)?;
            if batch.is_empty() {
                break;
            }
            retain(batch, end, &mut out, &mut kept)?;
        }
        Ok(())
    })();
    if let Err(e) = drained {
        error.get_or_insert_with(|| e.to_string());
    }
    let mut counter = |idx: u32, additional: u64| match obj.count("losses", idx) {
        Ok(value) => Some((value + additional).saturating_sub(baseline[idx as usize])),
        Err(e) => {
            error.get_or_insert_with(|| e.to_string());
            None
        }
    };
    let drops = counter(0, ring.malformed());
    let gaps = counter(1, 0);
    if error.is_some() {
        reason = "error";
    } else if omitted > 0 {
        reason = "limit";
    }
    let lost = if gaps == Some(0) && error.is_none() {
        drops
    } else {
        None
    };
    out.row(&json!({"record":"end","reason":reason,"finished_at":stamp(),"monotonic_ns":end,"events":kept,"lost":lost,"omitted":omitted,"output_drops":drops,"tracking_gaps":gaps,"error":error}))?;
    let status = out.finish(a)?;
    Ok(if reason == "limit" { 1 } else { status })
}
