use super::*;
use std::collections::{BTreeMap, BTreeSet};
const HASH: &str = "bpf-map-monitor/hash-endpoints/v1";
const SLOT: &str = "bpf-map-monitor/slot-publications/v1";
const LIFE: &str = "bpf-map-monitor/map-lifecycle/v1";
const V2: &str = "bpf-map-monitor/map-operations/v2";
fn short(v: &Value) -> bool {
    v.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 4096)
}
fn u32v(v: &Value) -> bool {
    v.as_u64().is_some_and(|n| u32::try_from(n).is_ok())
}
fn has(v: &Value, k: &Value) -> bool {
    v.as_array().is_some_and(|a| a.contains(k))
}
fn number(v: &Value, k: &str) -> Result<u64> {
    v[k].as_u64().with_context(|| format!("invalid {k}"))
}
fn header(h: &Value) -> Result<()> {
    let schema = string(h, "schema")?;
    let duration = h["duration_seconds"].as_f64().context("invalid duration")?;
    ensure!(
        h["record"] == "ready"
            && h["monotonic_ns"].is_u64()
            && ["node", "boot_id", "started_at", "source"]
                .iter()
                .all(|k| h[*k].is_string())
            && 0. < duration
            && duration <= 3600.,
        "invalid recording header"
    );
    if schema == LIFE {
        return Ok(());
    }
    let m = &h["map"];
    ensure!(
        duration >= 0.1
            && id(&m["id"])
            && m["name"].is_string()
            && short(&m["type"])
            && ["key_size", "value_size", "max_entries"]
                .iter()
                .all(|k| u32v(&m[*k]))
            && [
                "scope",
                "machine_id",
                "node",
                "source",
                "started_at",
                "boot_id"
            ]
            .iter()
            .all(|k| short(&h[*k])),
        "invalid operation identity, source or window"
    );
    if let Some(p) = h.get("time_bucket") {
        let w = number(p, "width_ns")?;
        let span = (duration * 1e9).round() as u64;
        ensure!(
            (schema == HASH || (schema == V2 && h["mode"] == "stats"))
                && fields(p, &["basis", "width_ns", "intervals", "cell_limit"])
                && (100_000_000..=3_600_000_000_000).contains(&w)
                && p["basis"] == "monotonic return time"
                && number(p, "intervals")? == span.div_ceil(w)
                && number(p, "intervals")? <= 512
                && (1..=4096).contains(&number(p, "cell_limit")?),
            "invalid completion-time bucket plan"
        )
    }
    if schema == HASH {
        let mut hooks = json!({"lookup":"__htab_map_lookup_elem","update":"htab_map_update_elem","delete":"htab_map_delete_elem"});
        if h["hooks"].get("lookup_wrapper").is_some() {
            hooks["lookup_wrapper"] = "htab_map_lookup_elem".into()
        }
        ensure!(
            m["type"] == "hash"
                && h["hooks"] == hooks
                && h["observer_holds_map_fd"] == true
                && fields(&h["checked_paths"], &["syscall", "bpf_socket_filter"]),
            "invalid hash endpoint source"
        );
        let mut lookup = false;
        for list in h["checked_paths"].as_object().unwrap().values() {
            let a = objects(list)?;
            let mut seen = BTreeSet::new();
            for op in a {
                let s = op.as_str().context("invalid checked path")?;
                ensure!(
                    hooks.get(s).is_some() && seen.insert(s),
                    "invalid or duplicated endpoint"
                );
                lookup |= s.starts_with("lookup")
            }
            ensure!(
                seen.contains("update") && seen.contains("delete"),
                "unverified hash update or delete path"
            );
        }
        ensure!(lookup, "no verified hash lookup path");
        return Ok(());
    }
    let limit = number(h, "event_limit")?;
    ensure!((1..=4096).contains(&limit), "invalid event limit");
    if schema == SLOT {
        ensure!(
            m["type"] == "array_of_maps"
                && m["key_size"] == 4
                && m["value_size"] == 4
                && number(h, "slot")? < number(m, "max_entries")?
                && h["mode"] == "events"
                && h["observer_holds_map_fd"] == true
                && h["hooks"]
                    == json!([
                        "bpf_fd_array_map_update_elem",
                        "fd_array_map_delete_elem",
                        "bpf_map_fd_get_ptr",
                        "bpf_map_fd_put_ptr"
                    ])
                && h["supported_operations"] == json!(["update", "delete"]),
            "invalid slot publication header"
        );
        return Ok(());
    }
    let oks = objects(&h["supported_operations"])?;
    let mut seen = BTreeSet::new();
    ensure!(
        (1..=64).contains(&oks.len())
            && oks
                .iter()
                .all(|v| short(v) && seen.insert(v.as_str().unwrap()))
            && matches!(h["mode"].as_str(), Some("stats" | "events")),
        "invalid operation modes"
    );
    ensure!(
        number(h, "key_bytes")? <= 16.min(number(m, "key_size")?)
            && number(h, "success_limit")?.checked_add(number(h, "failure_reserve")?)
                == Some(if h["mode"] == "events" { limit } else { 0 })
            && (h["mode"] != "stats" || h["key_bytes"] == 0),
        "invalid reserve or key prefix"
    );
    let enabled = seen.contains("lookup_and_delete");
    let hook = match m["type"].as_str() {
        Some("queue") => "queue_map_pop_elem",
        Some("stack") => "stack_map_pop_elem",
        Some("hash") => "htab_map_lookup_and_delete_elem",
        _ => "",
    };
    if schema == V2 {
        let hooks = objects(&h["hooks"])?;
        ensure!(
            h["observer_holds_map_fd"] == true && hooks.len() <= 16 && hooks.iter().all(short),
            "invalid syscall hook set"
        );
        let consume: Vec<_> = hooks
            .iter()
            .filter_map(Value::as_str)
            .filter(|h| {
                [
                    "queue_map_pop_elem",
                    "stack_map_pop_elem",
                    "htab_map_lookup_and_delete_elem",
                ]
                .contains(h)
            })
            .collect();
        if enabled {
            ensure!(
                !hook.is_empty()
                    && consume == [hook]
                    && h["consume_hook"] == hook
                    && h["consume_control"] == json!({"success":0,"empty":-2,"neighbor_events":0})
                    && h["consume_unavailable"].is_null()
                    && (m["type"] == "hash" || m["key_size"] == 0),
                "invalid lookup-and-delete control"
            )
        } else {
            ensure!(
                consume.is_empty()
                    && h["consume_hook"].is_null()
                    && h["consume_control"].is_null()
                    && short(&h["consume_unavailable"]),
                "missing lookup-and-delete coverage"
            )
        }
    } else {
        ensure!(!enabled, "lookup-and-delete requires a qualified source")
    }
    Ok(())
}
fn result_name(r: &Value) -> String {
    if let Some(outcome @ ("found" | "missing" | "success")) = r["outcome"].as_str() {
        return outcome.to_owned();
    }
    match r["result"].as_i64() {
        Some(0) => "ok".into(),
        Some(n) if n < 0 => match r["errno"].as_u64() {
            Some(1) => "EPERM".into(),
            Some(2) => "ENOENT".into(),
            Some(4) => "EINTR".into(),
            Some(5) => "EIO".into(),
            Some(7) => "E2BIG".into(),
            Some(9) => "EBADF".into(),
            Some(11) => "EAGAIN".into(),
            Some(12) => "ENOMEM".into(),
            Some(13) => "EACCES".into(),
            Some(14) => "EFAULT".into(),
            Some(16) => "EBUSY".into(),
            Some(17) => "EEXIST".into(),
            Some(19) => "ENODEV".into(),
            Some(22) => "EINVAL".into(),
            Some(28) => "ENOSPC".into(),
            Some(34) => "ERANGE".into(),
            Some(75) => "EOVERFLOW".into(),
            Some(95) => "EOPNOTSUPP".into(),
            _ => format!("errno {}", r["errno"]),
        },
        _ => display(&r["result"]),
    }
}
fn result(r: &Value, h: &Value) -> bool {
    has(&h["supported_operations"], &r["operation"])
        && r["result"]
            .as_i64()
            .is_some_and(|n| r["errno"].as_u64() == Some(if n < 0 { n.unsigned_abs() } else { 0 }))
}
fn counts(list: &Value, h: &Value) -> Result<()> {
    let hash = h["schema"] == HASH;
    let list = objects(list)?;
    let mut keys = BTreeSet::new();
    ensure!(
        list.len() <= if hash { 8196 } else { 512 },
        "too many counters"
    );
    for r in list {
        let n = number(r, "count")?;
        let op = string(r, "operation")?;
        if hash {
            ensure!(
                n > 0
                    && h["hooks"].get(op).is_some()
                    && r.get("errno").is_some()
                    && r.get("result").is_some(),
                "invalid hash endpoint counter"
            );
            if op.starts_with("lookup") {
                ensure!(
                    matches!(r["outcome"].as_str(), Some("found" | "missing"))
                        && r["errno"].is_null()
                        && r["result"].is_null(),
                    "invalid lookup outcome"
                )
            } else {
                let err = number(r, "errno")?;
                ensure!(
                    err <= 4095
                        && r["result"].as_i64() == Some(-(err as i64))
                        && r["outcome"] == if err == 0 { "success" } else { "error" },
                    "invalid hash endpoint result"
                )
            }
        } else {
            ensure!(result(r, h), "invalid syscall result counter")
        }
        ensure!(
            keys.insert((op, r["outcome"].as_str(), r["result"].as_i64())),
            "duplicate operation counter"
        )
    }
    Ok(())
}
fn event(r: &Value, h: &Value) -> Result<()> {
    let t = number(r, "monotonic_ns")?;
    let start = number(h, "monotonic_ns")?;
    ensure!(t >= start, "event precedes recording");
    if h["schema"] == LIFE {
        ensure!(
            matches!(r["action"].as_str(), Some("created" | "retiring"))
                && id(&r["id"])
                && ["key_size", "value_size", "max_entries", "task_pid"]
                    .iter()
                    .all(|k| u32v(&r[*k]))
                && ["name", "type", "task_comm"]
                    .iter()
                    .all(|k| r[*k].is_string()),
            "invalid map lifecycle event"
        );
    } else {
        let d = number(r, "dispatch_ns")?;
        ensure!(
            h["mode"] == "events"
                && r["id"] == h["map"]["id"]
                && result(r, h)
                && (start..=t).contains(&d)
                && u32v(&r["task_pid"])
                && u32v(&r["task_tid"])
                && r["task_comm"].is_string(),
            "invalid map operation event"
        );
        if h["schema"] == SLOT {
            let index = number(h, "slot")? as u32;
            ensure!(
                r["slot"] == index
                    && r["result"]
                        .as_i64()
                        .is_some_and(|n| (-4095..=0).contains(&n))
                    && (r["key_hex"] == format!("{index:08x}")
                        || r["key_hex"] == format!("{:08x}", index.swap_bytes()))
                    && d - start < (h["duration_seconds"].as_f64().unwrap() * 1e9).round() as u64,
                "invalid slot identity or timing"
            );
            for side in ["old", "new"] {
                let state = r[format!("{side}_state")].as_str();
                let key = format!("{side}_id");
                let obj = r.get(&key).context("missing slot object ID")?;
                ensure!(
                    if r["result"] != 0 {
                        state == Some("unchanged")
                    } else if side == "new" && r["operation"] == "delete" {
                        state == Some("empty")
                    } else {
                        matches!(state, Some("object" | "unknown"))
                    },
                    "invalid slot object transition"
                );
                ensure!(
                    if state == Some("object") {
                        id(obj)
                    } else {
                        obj.is_null()
                    },
                    "invalid slot object ID"
                );
            }
        } else {
            ensure!(
                ["batch_requested", "batch_returned"]
                    .iter()
                    .all(|k| r[*k].is_null() || u32v(&r[*k])),
                "invalid batch count"
            );
            if !r["key_hex"].is_null() {
                let k = string(r, "key_hex")?;
                ensure!(
                    k.len() % 2 == 0
                        && k.len() as u64 <= 2 * number(h, "key_bytes")?
                        && k.bytes().all(|c| c.is_ascii_hexdigit()),
                    "invalid key prefix"
                )
            }
            if r["operation"] == "lookup_and_delete" {
                ensure!(
                    r["batch_requested"].is_null()
                        && r["batch_returned"].is_null()
                        && (h["map"]["type"] == "hash" || r["key_hex"].is_null()),
                    "invalid lookup-and-delete event"
                )
            }
        }
    }
    Ok(())
}
fn buckets(h: &Value, e: &Value) -> Result<(Value, Value)> {
    let p = &h["time_bucket"];
    let series = &e["time_buckets"];
    ensure!(
        h.get("time_bucket").is_some() == e.get("time_buckets").is_some(),
        "inconsistent completion-time window"
    );
    if p.is_null() || series.is_null() {
        ensure!(
            p.is_null() || e["reason"] == "error",
            "missing completion-time series"
        );
        return Ok((Value::Null, "unavailable".into()));
    }
    let start = number(h, "monotonic_ns")?;
    let end = number(e, "monotonic_ns")?;
    let w = number(p, "width_ns")?;
    let arr = objects(series)?;
    ensure!(
        end >= start
            && end - start <= (h["duration_seconds"].as_f64().unwrap() * 1e9).round() as u64
            && arr.len() as u64 == (end - start).div_ceil(w),
        "invalid completion-time bounds"
    );
    let mut totals = BTreeMap::<String, u128>::new();
    let mut parts = BTreeMap::<String, u128>::new();
    let mut cells = 0;
    let mut missed = 0u64;
    let add = |list: &[Value], out: &mut BTreeMap<String, u128>| -> Result<()> {
        for r in list {
            let k = json!([r["operation"], r["outcome"], r["result"]]).to_string();
            *out.entry(k).or_default() += u128::from(number(r, "count")?)
        }
        Ok(())
    };
    for (i, b) in arr.iter().enumerate() {
        let lo = start + i as u64 * w;
        ensure!(
            b["start_ns"] == lo && b["end_ns"] == lo.saturating_add(w).min(end),
            "invalid completion-time interval"
        );
        missed = missed
            .checked_add(number(b, "unclassified")?)
            .context("classification count overflow")?;
        counts(&b["counts"], h)?;
        let rows = objects(&b["counts"])?;
        cells += rows.len();
        ensure!(
            rows.iter().all(|r| r["count"] != 0) && cells as u64 <= number(p, "cell_limit")?,
            "sparse counter budget exceeded"
        );
        add(rows, &mut parts)?;
    }
    if let Some(list) = e["counts"].as_array() {
        add(list, &mut totals)?
    }
    let gaps = e.get("stats_drops").unwrap_or(&e["counter_gaps"]).as_u64();
    let diff = |a: &BTreeMap<String, u128>, b: &BTreeMap<String, u128>| {
        a.iter()
            .map(|(k, x)| x.saturating_sub(b.get(k).copied().unwrap_or(0)))
            .sum::<u128>()
    };
    let msg = if e["counter_gaps"].as_u64().unwrap_or(0) > 0 {
        "source coverage incomplete"
    } else if gaps.is_none() || e["counts"].is_null() {
        "unavailable"
    } else if missed != 0 || gaps != Some(0) {
        let g = gaps.unwrap() as u128;
        if parts.values().sum::<u128>() + u128::from(missed) != totals.values().sum::<u128>() + g {
            "different totals"
        } else if diff(&parts, &totals) > g || diff(&totals, &parts) > missed.into() {
            "different outcomes"
        } else {
            "classification incomplete"
        }
    } else if totals == parts {
        "matched"
    } else {
        "different outcomes"
    };
    Ok((missed.into(), msg.into()))
}
fn finish(h: &Value, e: &Value, ev: &[Value]) -> Result<()> {
    let life = h["schema"] == LIFE;
    let hash = h["schema"] == HASH;
    let slot = h["schema"] == SLOT;
    let err = e["reason"] == "error";
    ensure!(
        e["reason"].is_string()
            && e["finished_at"].is_string()
            && (life || matches!(e["reason"].as_str(), Some("duration" | "error" | "stopped")))
            && (e["error"].is_null() || short(&e["error"])),
        "invalid end record"
    );
    if e.get("monotonic_ns").is_some() || !life {
        let n = number(e, "monotonic_ns")?;
        ensure!(
            n >= number(h, "monotonic_ns")?
                && ev
                    .iter()
                    .all(|r| r["monotonic_ns"].as_u64().unwrap_or(u64::MAX) <= n),
            "event falls outside recording window"
        )
    }
    let n = ev.len() as u64;
    if !hash {
        ensure!(e["events"] == n, "end count differs from retained events")
    }
    let nullable = |k: &str| e.get(k).is_some_and(|v| v.is_u64() || (err && v.is_null()));
    if life {
        for k in ["lost", "output_drops", "tracking_gaps"] {
            ensure!(
                e[k].is_null() || e[k].is_u64(),
                "invalid lifecycle loss counter"
            )
        }
        ensure!(
            e.get("omitted").is_none_or(Value::is_u64),
            "invalid lifecycle omission count"
        );
        ensure!(
            e["lost"].is_null()
                || (e["tracking_gaps"].as_u64().unwrap_or(0) == 0
                    && !err
                    && (e["output_drops"].is_null() || e["output_drops"] == e["lost"])),
            "inconsistent lifecycle loss"
        );
    } else if slot {
        ensure!(
            [
                "observed",
                "lost",
                "omitted",
                "in_flight",
                "tracking_gaps",
                "read_errors",
                "admission_end_ns"
            ]
            .iter()
            .all(|k| nullable(k)),
            "invalid slot end counters"
        );
        if let Some(t) = e["admission_end_ns"].as_u64() {
            ensure!(
                (number(h, "monotonic_ns")?..=number(e, "monotonic_ns")?).contains(&t)
                    && ev
                        .iter()
                        .all(|v| v["dispatch_ns"].as_u64().unwrap_or(u64::MAX) <= t),
                "slot admitted after cutoff"
            )
        }
        ensure!(
            err || number(e, "observed")? as u128
                == u128::from(n)
                    + u128::from(number(e, "lost")?)
                    + u128::from(number(e, "omitted")?),
            "slot end counts do not reconcile"
        )
    } else {
        if hash {
            ensure!(nullable("counter_gaps"), "invalid hash end coverage")
        } else {
            ensure!(
                ["omitted", "output_drops", "tracking_gaps", "stats_drops"]
                    .iter()
                    .all(|k| nullable(k))
                    && (e["lost"].is_null() || e["lost"].is_u64())
                    && e.get("delete_stack_misses")
                        .is_none_or(|_| nullable("delete_stack_misses")),
                "invalid syscall end or loss counts"
            );
            if h["schema"] == V2 {
                ensure!(
                    nullable("consume_stack_misses")
                        && (e["consume_stack_misses"].as_u64().unwrap_or(0) == 0
                            || e["lost"].is_null()),
                    "inconsistent consume-hook gap count"
                )
            }
        }
        if !e["counts"].is_null() {
            counts(&e["counts"], h)?
        } else {
            ensure!(err && e.get("counts").is_some(), "missing result counts")
        }
        buckets(h, e)?;
    }
    Ok(())
}
pub fn summarize(a: &Args, rows: &[Value]) -> Result<(Value, i32)> {
    let h = &rows[0];
    header(h)?;
    let e = rows.last().filter(|r| r["record"] == "end");
    let events = &rows[1..rows.len() - usize::from(e.is_some())];
    let life = h["schema"] == LIFE;
    let hash = h["schema"] == HASH;
    let slot = h["schema"] == SLOT;
    ensure!(
        events.len() as u64
            <= if life {
                8192
            } else {
                h["event_limit"].as_u64().unwrap_or(0)
            },
        "recording exceeds the event limit"
    );
    for r in events {
        ensure!(r["record"] == "event", "unexpected event record");
        event(r, h)?
    }
    if let Some(end) = e {
        finish(h, end, events)?
    }
    let src = if life {
        "lifecycle"
    } else if hash {
        "hash-endpoints"
    } else if slot {
        "slot-publications"
    } else {
        "userspace"
    };
    let details = !hash && h["mode"] != "stats";
    let mut c: Value =
        serde_json::from_str::<Value>(include_str!("source-descriptions.json"))?[src].clone();
    for k in [
        "observed",
        "retained",
        "omitted",
        "lost",
        "output_drops",
        "gaps",
        "in_flight",
        "read_errors",
        "counter_gaps",
        "delete_stack_misses",
        "consume_stack_misses",
        "all_writers_total",
        "reconciliation",
    ] {
        c[k] = Value::Null
    }
    c["status"] = "open".into();
    c["source"] = src.into();
    c["detail_mode"] = if details { "events" } else { "counters" }.into();
    c["unreadable_tail_bytes"] = h["unreadable_tail_bytes"].clone();
    if details {
        c["retained"] = events.len().into()
    }
    if src == "userspace" {
        let ops = objects(&h["supported_operations"])?;
        let text = ops
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        c["observes"]
            .as_array_mut()
            .unwrap()
            .push(format!("Enabled operations: {text}.").into());
        if ops.contains(&json!("lookup_and_delete")) {
            let what = match h["map"]["type"].as_str() {
                Some("queue") => "remove the first queued value",
                Some("stack") => "remove the top value",
                _ => "read and remove a keyed entry",
            };
            c["observes"].as_array_mut().unwrap().push(
                format!("Lookup-and-delete requests to {what}. A copy error can follow removal.")
                    .into(),
            )
        } else {
            let reason = h["consume_unavailable"]
                .as_str()
                .unwrap_or("This recording has no qualified dispatch hook.");
            c["misses"].as_array_mut().unwrap().push(
                format!("Lookup-and-delete requests, including queue and stack pops. {reason}")
                    .into(),
            )
        }
    }
    if let Some(e) = e {
        c["gaps"] = e[if hash {
            "counter_gaps"
        } else {
            "tracking_gaps"
        }]
        .clone();
        if details {
            for k in ["lost", "omitted"] {
                c[k] = e[k].clone()
            }
            c["output_drops"] = e.get("output_drops").unwrap_or(&e["lost"]).clone()
        }
        if src == "userspace" {
            for (k, f) in [
                ("counter_gaps", "stats_drops"),
                ("delete_stack_misses", "delete_stack_misses"),
                ("consume_stack_misses", "consume_stack_misses"),
            ] {
                c[k] = e[f].clone()
            }
            let event_total = c["omitted"]
                .as_u64()
                .zip(c["output_drops"].as_u64())
                .filter(|_| details)
                .map(|(x, y)| x as u128 + y as u128 + events.len() as u128);
            if let Some((counts, gaps)) = e["counts"].as_array().zip(c["counter_gaps"].as_u64()) {
                let observed = counts
                    .iter()
                    .filter_map(|r| r["count"].as_u64())
                    .map(u128::from)
                    .sum::<u128>()
                    + gaps as u128;
                c["observed"] = json!(observed);
                if let Some(total) = event_total {
                    c["reconciliation"] = if total == observed {
                        "matched"
                    } else {
                        "source counters differ from event accounting"
                    }
                    .into()
                }
            } else if e["reason"] != "error" {
                c["observed"] = json!(event_total)
            }
        } else if hash {
            c["counter_gaps"] = e["counter_gaps"].clone()
        } else if slot {
            for k in ["observed", "in_flight", "read_errors"] {
                c[k] = e[k].clone()
            }
        } else if let Some((lost, omitted)) = e["lost"].as_u64().zip(e["omitted"].as_u64()) {
            c["observed"] = json!(events.len() as u128 + lost as u128 + omitted as u128)
        }
        if h.get("time_bucket").is_some() {
            let (m, msg) = buckets(h, e)?;
            c["bucket_unclassified"] = m;
            c["bucket_reconciliation"] = msg
        }
        c["status"] = if e["reason"] == "error" || !e["error"].is_null() {
            "error"
        } else if (h.get("time_bucket").is_some() && c["bucket_reconciliation"] != "matched")
            || c["gaps"] != 0
            || (details && (c["lost"] != 0 || c["omitted"] != 0))
            || [
                "output_drops",
                "counter_gaps",
                "delete_stack_misses",
                "consume_stack_misses",
                "in_flight",
                "read_errors",
            ]
            .iter()
            .any(|k| c[*k].as_u64().unwrap_or(0) > 0)
            || c["reconciliation"] == "source counters differ from event accounting"
            || e["reason"] == "limit"
            || (slot
                && ["observed", "in_flight", "read_errors"]
                    .iter()
                    .any(|k| c[*k].is_null()))
        {
            "gaps"
        } else {
            "settled"
        }
        .into();
    }
    let failures = a.flag("failures");
    let q = a.get("find").or_else(|| a.get("name")).unwrap_or("");
    let needle = q.to_lowercase();
    ensure!(
        !failures || !life,
        "--failures applies to operation windows"
    );
    let keep = |r: &Value| !failures || r["result"].as_i64().is_some_and(|v| v < 0);
    let ev: Vec<_> = events
        .iter()
        .filter(|r| {
            if life {
                r["name"]
                    .as_str()
                    .unwrap_or("")
                    .to_lowercase()
                    .contains(&needle)
                    || display(&r["type"]).to_lowercase().contains(&needle)
                    || display(&r["id"]) == needle
            } else {
                let mut terms: Vec<_> = [
                    "operation",
                    "task_pid",
                    "task_tid",
                    "task_comm",
                    "key_hex",
                    "old_id",
                    "new_id",
                    "old_state",
                    "new_state",
                    "slot",
                ]
                .iter()
                .filter(|k| !r[**k].is_null())
                .map(|k| display(&r[*k]))
                .collect();
                terms.push(result_name(r));
                keep(r) && terms.join(" ").to_lowercase().contains(&needle)
            }
        })
        .collect();
    let status = i32::from(c["status"] != "settled");
    let mut out = json!({"ready":h,"end":e,"events":ev,"coverage":c});
    if !life {
        let filtered = |list: &Value| {
            list.as_array()
                .map(|a| a.iter().filter(|r| keep(r)).cloned().collect::<Vec<_>>())
        };
        out["counts"] = json!(e.and_then(|r| filtered(&r["counts"])));
        out["filters"] = json!({"failures":failures,"event_text":q});
        if h.get("time_bucket").is_some() {
            out["time_buckets"] = json!(e.and_then(|r| r["time_buckets"].as_array()).map(|a| a
                .iter()
                .map(|r| {
                    let mut row = r.clone();
                    row["counts"] = json!(filtered(&r["counts"]));
                    row
                })
                .collect::<Vec<_>>()))
        }
    }
    Ok((out, status))
}
