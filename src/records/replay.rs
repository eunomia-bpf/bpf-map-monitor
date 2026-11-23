use super::*;
use std::collections::{BTreeMap, BTreeSet};
const PREFIX: &str = "bpf-map-monitor/";
fn line_bound(h: &Value) -> usize {
    match h["schema"].as_str() {
        Some("bpf-map-monitor/map-lifecycle/v1") => 16384,
        Some("bpf-map-monitor/map-pressure/v1") => 8192,
        _ if h.get("time_bucket").is_some() => 2 * MIB,
        _ if h["source"] == "kernel element count" => 16384,
        _ => MIB,
    }
}
pub fn parse(raw: &[u8]) -> Result<Vec<Value>> {
    if let Ok(v) = input::json(raw) {
        ensure!(v.is_object(), "expected a recording object");
        if v["record"] == "ready" || v["record"] == "map" {
            ensure!(
                raw.len() <= line_bound(&v),
                "recording header exceeds the line limit"
            )
        }
        return Ok(vec![v]);
    }
    ensure!(raw.len() <= 16 * MIB, "recording exceeds 16 MiB");
    let mut rows: Vec<Value> = vec![];
    for line in raw.split_inclusive(|c| *c == b'\n') {
        let line_limit = rows.first().map_or(MIB, line_bound);
        ensure!(
            line.len() <= line_limit && rows.len() <= 8193,
            "recording exceeds line or event limit"
        );
        match input::json(line) {
            Ok(v) => {
                ensure!(v.is_object(), "expected a recording row object");
                if rows.is_empty() {
                    ensure!(
                        line.len() <= line_bound(&v),
                        "recording header exceeds the line limit"
                    )
                }
                rows.push(v)
            }
            Err(e) => {
                if !line.ends_with(b"\n")
                    && !rows.is_empty()
                    && rows.last().unwrap()["record"] != "end"
                    && (e.is::<input::Syntax>()
                        || e.downcast_ref::<serde_json::Error>()
                            .is_some_and(|j| j.is_eof() || j.is_syntax()))
                {
                    if rows[0]["schema"] != "bpf-map-monitor/map-pressure/v1" {
                        rows[0]["unreadable_tail_bytes"] = line.len().into()
                    }
                    break;
                }
                return Err(e.context("invalid recording row"));
            }
        }
    }
    ensure!(!rows.is_empty(), "empty recording");
    Ok(rows)
}
fn occupancy(rows: &[Value]) -> Result<(Value, i32)> {
    let h = &rows[0];
    let m = &h["map"];
    ensure!(
        h["unit"] == "entries"
            && matches!(
                m["type"].as_str(),
                Some("hash" | "percpu_hash" | "lru_hash" | "lru_percpu_hash")
            )
            && id(&m["id"])
            && m["name"].is_string()
            && ["key_bytes", "value_bytes"].iter().all(|k| id(&m[*k]))
            && m["max_entries"]
                .as_u64()
                .is_some_and(|n| u32::try_from(n).is_ok())
            && ["node", "boot_id"]
                .iter()
                .all(|k| m[*k].as_str().is_some_and(|s| !s.is_empty())),
        "invalid saved occupancy identity"
    );
    let requested = h["requested_samples"]
        .as_u64()
        .context("missing sample count")?;
    let n = rows.len() - 1;
    ensure!(
        (1..=3600).contains(&requested)
            && n as u64 <= requested
            && (n as u64 != requested || h.get("unreadable_tail_bytes").is_none())
            && h["interval_seconds"]
                .as_f64()
                .is_some_and(|x| (0.1..=3600.).contains(&x))
            && h["setup_ns"].is_u64(),
        "invalid occupancy sample count or interval"
    );
    let mut offset = 0;
    let mut partial = n as u64 != requested;
    for (i, r) in rows[1..].iter().enumerate() {
        ensure!(
            r["record"] == "sample"
                && r["sequence"] == i + 1
                && r["offset_ns"].as_u64().is_some_and(|n| n >= offset)
                && r["read_ns"].is_u64()
                && r["missed_intervals"].is_u64()
                && ["started_at", "finished_at"].iter().all(|k| {
                    chrono::DateTime::parse_from_rfc3339(r[*k].as_str().unwrap_or("")).is_ok()
                }),
            "invalid occupancy sample sequence or timestamp"
        );
        offset = r["offset_ns"].as_u64().unwrap();
        if r["state"] == "observed" {
            ensure!(
                r["entries"]
                    .as_u64()
                    .is_some_and(|n| Some(n) <= m["max_entries"].as_u64())
                    && r.get("error").is_none(),
                "occupancy exceeds capacity"
            )
        } else {
            ensure!(
                r["state"] == "unavailable"
                    && r.get("entries").is_some_and(Value::is_null)
                    && r["error"].as_str().is_some_and(|s| !s.is_empty()),
                "invalid unavailable occupancy"
            );
            partial = true
        }
    }
    let mut header = h.clone();
    let tail = header
        .as_object_mut()
        .unwrap()
        .remove("unreadable_tail_bytes")
        .unwrap_or(0.into());
    Ok((
        json!({"header":header,"samples":rows[1..],"missing_samples":requested-n as u64,"unreadable_tail_bytes":tail}),
        i32::from(partial),
    ))
}
fn ns(v: &Value) -> bool {
    v.is_null()
        || v.as_str()
            .and_then(|s| s.strip_prefix("pid:["))
            .and_then(|s| s.strip_suffix(']'))
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}
fn proc_valid(v: &Value) -> bool {
    id(&v["pid"])
        && v["start_ticks"].is_u64()
        && v["comm"]
            .as_str()
            .is_some_and(|s| s.chars().count() <= 256 && printable(s))
        && v.get("process_pid_namespace").is_some_and(ns)
}
fn holders(a: &Args, h: &Value) -> Result<(Value, i32)> {
    let mut h = h.clone();
    let scope = &h["scope"];
    let c = &h["coverage"];
    ensure!(
        h["source"] == "Linux procfs process-leader fd and fdinfo"
            && fields(scope, &["pid", "map_id"])
            && ["pid", "map_id"]
                .iter()
                .all(|k| scope[*k].is_null() || id(&scope[*k]))
            && ["observer_pid_namespace", "pid_namespace"]
                .iter()
                .all(|k| h.get(*k).is_some_and(ns))
            && h.get("procfs_hidepid")
                .is_some_and(|v| v.is_null() || matches!(v.as_str(), Some("0" | "1" | "2" | "4"))),
        "invalid FD scan scope"
    );
    observation::check_identity(&selected(
        &h,
        &["node", "machine_id", "boot_id", "mount_namespace"],
    ))?;
    utc(&h["started_at"])?;
    utc(&h["finished_at"])?;
    ensure!(
        h["elapsed_ns"].is_u64()
            && (h["fdinfo_o_path"].is_null()
                || h["fdinfo_o_path"]
                    .as_u64()
                    .is_some_and(|v| v >= 4 && v.is_power_of_two())),
        "invalid FD observation window or flags"
    );
    let counters = [
        "processes_seen",
        "processes_scanned",
        "fds_seen",
        "fds_checked",
        "fdinfo_reads",
        "processes_denied",
        "processes_vanished",
        "processes_unreadable",
        "fds_denied",
        "fds_vanished",
        "fds_unreadable",
        "stop_reason",
    ];
    ensure!(
        fields(c, &counters)
            && counters[..11]
                .iter()
                .all(|k| c[*k].as_u64().is_some_and(|n| u32::try_from(n).is_ok()))
            && matches!(
                c["stop_reason"].as_str(),
                Some("finished" | "listing_failed" | "time_limit" | "process_limit" | "fd_limit")
            ),
        "invalid FD coverage counters"
    );
    let n = |k: &str| c[k].as_u64().unwrap();
    let gaps = |k: &str| {
        ["denied", "vanished", "unreadable"]
            .iter()
            .map(|f| n(&format!("{k}_{f}")))
            .sum::<u64>()
    };
    ensure!(
        n("processes_seen") <= 8192
            && n("fds_seen") <= 65536
            && n("fds_checked") + gaps("fds") == n("fds_seen")
            && n("processes_scanned") + gaps("processes")
                == n("processes_seen") + u64::from(c["stop_reason"] == "listing_failed")
            && n("fdinfo_reads") <= n("fds_seen")
            && (scope["pid"].is_null() || n("processes_seen") <= 1),
        "FD counts do not reconcile"
    );
    let unrestricted = scope["pid"].is_u64() || h["procfs_hidepid"] == "0";
    let base_ok = gaps("fds") + gaps("processes") == 0 && c["stop_reason"] == "finished";
    let status = if n("processes_scanned") == 0 {
        "unavailable"
    } else if unrestricted && base_ok {
        "ok"
    } else {
        "partial"
    };
    ensure!(
        h["status"] == status
            || (h["status"] == "ok"
                && h["procfs_hidepid"].is_null()
                && base_ok
                && status == "partial"),
        "FD scan status conflicts with coverage"
    );
    let proc = &h["process"];
    ensure!(
        proc.is_null() || (proc_valid(proc) && proc["pid"] == scope["pid"]),
        "invalid saved process identity"
    );
    let rows = objects(&h["holders"])?;
    let mut ids = BTreeMap::new();
    let mut fds = BTreeSet::new();
    let mut maps = BTreeSet::new();
    for r in rows {
        ensure!(
            proc_valid(r)
                && id(&r["map_id"])
                && (scope["pid"].is_null() || r["pid"] == scope["pid"])
                && (scope["map_id"].is_null() || r["map_id"] == scope["map_id"]),
            "holder outside scan scope"
        );
        let p = r["pid"].as_u64().unwrap();
        let ident = selected(r, &["pid", "comm", "start_ticks", "process_pid_namespace"]);
        ensure!(
            maps.insert((p, r["map_id"].as_u64().unwrap()))
                && ids.get(&p).is_none_or(|v| *v == ident)
                && (scope["pid"].is_null()
                    || ident
                        == selected(
                            proc,
                            &["pid", "comm", "start_ticks", "process_pid_namespace"]
                        )),
            "inconsistent holder identity"
        );
        ids.insert(p, ident);
        let numbers = objects(&r["fds"])?;
        ensure!(!numbers.is_empty(), "missing file descriptors");
        for f in numbers {
            let fd = f.as_u64().context("invalid FD number")?;
            ensure!(
                fd <= u32::MAX as u64 && fds.insert((p, fd)),
                "duplicate or invalid FD"
            );
            if let Some(flags) = r.get("fd_flags") {
                ensure!(
                    flags.as_object().is_some_and(|o| o.len() == numbers.len())
                        && flags.get(fd.to_string()).is_some_and(
                            |n| n.is_null() || n.as_u64().is_some_and(|v| v <= u32::MAX as u64)
                        ),
                    "invalid open flags"
                )
            }
        }
    }
    ensure!(
        ids.len() as u64 <= n("processes_scanned")
            && fds.len() as u64 <= n("fdinfo_reads").min(n("fds_checked")),
        "holders exceed scan coverage"
    );
    let pid = a.get("pid").map(str::parse::<u64>).transpose()?;
    let mid = a
        .get("map")
        .or_else(|| a.get("map_id"))
        .map(str::parse::<u64>)
        .transpose()?;
    ensure!(
        !(mid.is_some() && pid.is_some()),
        "select either a map or a process"
    );
    let limited = a.route == ["relations"]
        && ((mid.is_some() && !scope["pid"].is_null())
            || (pid.is_some() && !scope["map_id"].is_null()));
    h["status"] = status.into();
    if pid.is_some() || mid.is_some() {
        h["schema"] = "bpf-map-monitor/map-holder-query/v1".into();
        h["query"] = json!({"pid":pid,"map_id":mid});
        h["holders"]
            .as_array_mut()
            .unwrap()
            .retain(|r| pid.is_none_or(|p| r["pid"] == p) && mid.is_none_or(|m| r["map_id"] == m));
        if limited {
            h["query_coverage"] = "limited to original scan target".into()
        }
    }
    Ok((h, i32::from(limited || status != "ok")))
}
fn pressure(rows: &[Value]) -> Result<(Value, i32)> {
    let h = &rows[0];
    let m = &h["map"];
    let metric = string(h, "metric")?;
    let(unit,source,scope)=match metric{
        "hash-members" if matches!(m["type"].as_str(),Some("hash"|"percpu_hash"|"lru_hash"|"lru_percpu_hash"))=>("entries","Kernel-maintained element count","Distinct keys at each read, including per-CPU hash keys once."),
        "ring-backlog" if m["type"]=="ringbuf"=>("bytes","bpf_ringbuf_query(BPF_RB_AVAIL_DATA)","Reserved bytes awaiting the consumer, including headers, padding and pending records."),
        "cpumap-drops" if m["type"]=="cpumap"=>("packets","xdp_cpumap_enqueue.drops","Packets rejected at enqueue on this CPU map during the window. Later processing is outside this source."),
        _=>bail!("invalid measurement metric or map type")
    };
    ensure!(
        h["record"] == "ready"
            && id(&m["id"])
            && id(&m["max_entries"])
            && m["name"].is_string()
            && ["node", "boot_id"].iter().all(|k| m[*k]
                .as_str()
                .is_some_and(|s| !s.is_empty() && s.len() <= 256))
            && h["monotonic_ns"].is_u64()
            && h["started_at"]
                .as_str()
                .is_some_and(|s| !s.is_empty() && s.len() <= 64),
        "invalid measurement window or identity"
    );
    let num = |v: &Value, k: &str| {
        v[k].as_u64()
            .with_context(|| format!("invalid measurement {k}"))
    };
    let span = num(h, "duration_ns")?;
    let period = num(h, "interval_ns")?;
    ensure!(
        [span, period]
            .iter()
            .all(|n| (100_000_000..=3_600_000_000_000).contains(n)),
        "invalid sampling schedule"
    );
    let last = span.div_ceil(period);
    ensure!(
        last <= 3600 && rows.len() as u64 <= last + 3,
        "measurement exceeds its schedule"
    );
    let end = rows.last().filter(|v| v["record"] == "end");
    let samples = &rows[1..rows.len() - usize::from(end.is_some())];
    let mut prior = None;
    let mut finish = 0;
    let mut unavail = 0u64;
    let mut prev_value = None;
    let drops = metric == "cpumap-drops";
    for (i, s) in samples.iter().enumerate() {
        let (seq, begin, stop) = (num(s, "sequence")?, num(s, "begin_ns")?, num(s, "end_ns")?);
        let expected = if let Some(b) = s.get("boundary_ns") {
            let b = b.as_u64().context("invalid boundary")?;
            ensure!(
                drops
                    && i + 1 == samples.len()
                    && b > 0
                    && b < span
                    && begin >= b
                    && end.is_none_or(|e| e["reason"] == "stopped" && e["cutoff_ns"] == b),
                "invalid stopped enqueue boundary"
            );
            b.div_ceil(period)
        } else if begin >= span {
            last
        } else {
            begin / period
        };
        ensure!(
            s["record"] == "sample"
                && seq == expected
                && prior.is_none_or(|p| seq > p)
                && begin >= finish
                && stop >= begin,
            "invalid sample sequence or timing"
        );
        prior = Some(seq);
        finish = stop;
        if s["state"] == "read" {
            let value = num(s, "value")?;
            ensure!(
                s["error"].is_null()
                    && if drops {
                        prev_value.is_none_or(|p| value >= p)
                    } else {
                        value <= num(m, "max_entries")?
                    },
                "invalid pressure reading"
            );
            prev_value = Some(value)
        } else {
            ensure!(
                s["state"] == "unavailable"
                    && s["value"].is_null()
                    && s["error"]
                        .as_str()
                        .is_some_and(|s| !s.is_empty() && s.len() <= 400),
                "invalid unavailable reading"
            );
            unavail += 1
        }
    }
    let missed = prior.map_or(0, |p| p + 1) - samples.len() as u64;
    if let Some(e) = end {
        ensure!(
            matches!(e["reason"].as_str(), Some("duration" | "stopped"))
                && e["samples"] == samples.len()
                && e["unavailable"] == unavail
                && e["missed"] == missed
                && num(e, "elapsed_ns")? >= finish
                && e["finished_at"].is_string()
                && (e["reason"] != "duration" || prior == Some(last)),
            "measurement totals disagree with samples"
        );
        if let Some(cutoff) = e.get("cutoff_ns") {
            let c = cutoff.as_u64().context("invalid cutoff")?;
            let row = samples.last().context("missing cutoff reading")?;
            ensure!(
                drops
                    && c <= span
                    && (e["reason"] != "duration" || c == span)
                    && (e["reason"] != "stopped" || row["boundary_ns"] == c)
                    && c <= num(row, "begin_ns")?,
                "invalid enqueue observation cutoff"
            )
        }
    }
    Ok((
        json!({"schema":h["schema"],"metric":metric,"unit":unit,"source":source,"map":m,"window":h,"samples":samples,"end":end,"complete":end.is_some(),"coverage":{"scope":scope,"mode":if drops{"per-CPU aggregate"}else{"sampled gauge"},"event_transport":"none","unmeasured_observer_hook_misses":drops}}),
        i32::from(end.is_none() || samples.is_empty() || missed > 0 || unavail > 0),
    ))
}
pub fn report(a: &Args, rows: &[Value]) -> Result<(Value, i32)> {
    let h = rows.first().context("empty recording")?;
    let schema = match h.get("schema") {
        Some(v) => v
            .as_str()
            .and_then(|v| v.strip_prefix(PREFIX))
            .filter(|s| !s.is_empty())
            .context("unrecognized saved recording schema")?,
        None => "",
    };
    let rt = a.route.iter().map(String::as_str).collect::<Vec<_>>();
    let family = match schema {
        "map-operations/v1"
        | "map-operations/v2"
        | "slot-publications/v1"
        | "hash-endpoints/v1" => "operations",
        "map-lifecycle/v1" => "lifecycle",
        "map-pressure/v1" => "pressure",
        "map-holders/v1" => "holders",
        "key-watch/v1" => "watch",
        "" if h["record"] == "map" && h["source"] == "kernel element count" => "occupancy",
        "" if h.get("samples").is_some()
            && h.get("key_hex").is_some()
            && h.get("map").is_some() =>
        {
            "readings"
        }
        _ => bail!("unrecognized saved recording schema"),
    };
    match rt.as_slice() {
        ["stats", "operations"] => {
            ensure!(
                family == "operations" && (schema == "hash-endpoints/v1" || h["mode"] == "stats"),
                "select a count recording; use report FILE for individual events"
            );
            ensure!(
                !a.flag("failures") || a.get("format") != Some("jsonl"),
                "--failures applies to a text or JSON report"
            )
        }
        ["stats", s @ ("occupancy" | "drops")] => ensure!(
            family == "pressure" && (h["metric"] == "cpumap-drops") == (*s == "drops"),
            "selected recording contains another measurement"
        ),
        ["diff", "value"] | ["stats", "counter"] => ensure!(
            matches!(family, "watch" | "readings"),
            "select saved readings for this measurement"
        ),
        ["maps", "holders"] | ["relations"] => ensure!(
            family == "holders"
                && (rt[0] != "relations"
                    || a.get("kind") == Some("process")
                    || a.get("pid").is_some()),
            "select a saved process FD scan"
        ),
        ["maps", "operations"] => {
            ensure!(family == "operations", "select a map operations recording")
        }
        ["maps", "history"] => ensure!(family == "lifecycle", "select a map lifecycle recording"),
        ["maps", "record" | "trace" | "stats"]
        | ["report"]
        | ["maps", "monitor"]
        | ["ui"]
        | ["trace", _] => {}
        ["watch"] => ensure!(family == "watch", "select a key watch recording"),
        _ => bail!("recording does not support {}", a.route.join(" ")),
    }
    if a.get("file").is_some()
        && matches!(rt.first(), Some(&"stats"))
        && matches!(rt.get(1), Some(&"operations" | &"drops" | &"occupancy"))
    {
        ensure!(
            ["map_id", "pin", "duration", "bucket", "source", "save", "interval"]
                .iter()
                .all(|k| a.get(k).is_none()),
            "with --from FILE use only output and filter options"
        )
    }
    ensure!(
        !a.flag("reverse") && a.get("sort").is_none() && !a.flag("include_history"),
        "inventory sorting and history apply to map samples"
    );
    ensure!(
        family == "operations" || !a.flag("failures"),
        "--failures selects negative returns in a saved map operation window"
    );
    ensure!(
        matches!(family, "operations" | "lifecycle") || a.get("name").unwrap_or("").is_empty(),
        "the name filter applies to inventories and event recordings"
    );
    match family {
        "operations" | "lifecycle" => super::events::summarize(a, rows),
        "pressure" => pressure(rows),
        "holders" => {
            ensure!(rows.len() == 1, "unexpected data after FD scan");
            holders(a, h)
        }
        "occupancy" => occupancy(rows),
        _ => crate::watch::report(a, rows),
    }
}
fn outcome_row(r: &Value) -> String {
    let mut result = r["outcome"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| display(&r["result"]));
    if let Some(errno) = r["errno"].as_u64().filter(|&n| n > 0) {
        result += &format!(" (errno {errno})")
    }
    format!(
        "{:<16}  {:<16}  {}",
        display(&r["operation"]),
        result,
        display(&r["count"])
    )
}
fn seconds(ns: u64) -> String {
    format!("{}.{:06}s", ns / 1_000_000_000, (ns % 1_000_000_000) / 1000)
}
// Older collectors dated END after detaching probes. Duration and rate use
// the monotonic stop boundary. Retain the source timestamp for comparison.
fn finish_label(h: &Value, e: &Value) -> Vec<String> {
    let recorded = display(&e["finished_at"]);
    let derived = h["started_at"]
        .as_str()
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
        .and_then(|start| {
            let elapsed = e["monotonic_ns"]
                .as_u64()?
                .checked_sub(h["monotonic_ns"].as_u64()?)?;
            start.checked_add_signed(chrono::Duration::microseconds(
                i64::try_from(elapsed / 1000).ok()?,
            ))
        });
    if let Some(stop) = derived {
        if chrono::DateTime::parse_from_rfc3339(&recorded).is_ok_and(|t| t != stop) {
            return vec![
                format!(
                    "End (derived)  {}   {}",
                    stop.to_rfc3339(),
                    display(&e["reason"])
                ),
                format!("Source-recorded finish  {recorded}"),
            ];
        }
    }
    vec![format!("End  {recorded}   {}", display(&e["reason"]))]
}
pub fn lines(v: &Value) -> Vec<String> {
    if v.get("ready").is_some() && v.get("events").is_some() {
        let h = &v["ready"];
        let c = &v["coverage"];
        let mut lines = vec![
            format!(
                "{}   {}   {}",
                display(&h["node"]),
                display(&c["title"]),
                display(&h["started_at"])
            ),
            format!("Source  {}", display(&h["source"])),
        ];
        if !h["map"].is_null() {
            lines.push(format!(
                "Map #{}   {}   {}",
                display(&h["map"]["id"]),
                display(&h["map"]["name"]),
                display(&h["map"]["type"])
            ))
        }
        for r in v["events"].as_array().into_iter().flatten() {
            let event = if r.get("action").is_some() {
                format!(
                    "{}  #{}  {}  {}",
                    display(&r["action"]),
                    display(&r["id"]),
                    display(&r["name"]),
                    display(&r["type"])
                )
            } else if r.get("slot").is_some() {
                format!(
                    "{}  slot {}   previous {} {}   published {} {}   return {}",
                    display(&r["operation"]),
                    display(&r["slot"]),
                    display(&r["old_state"]),
                    display(&r["old_id"]),
                    display(&r["new_state"]),
                    display(&r["new_id"]),
                    display(&r["result"])
                )
            } else {
                format!(
                    "{}  PID {}  {}   return {}",
                    display(&r["operation"]),
                    display(&r["task_pid"]),
                    display(&r["task_comm"]),
                    display(&r["result"])
                )
            };
            let origin = h["monotonic_ns"].as_u64().unwrap_or(0);
            let elapsed = r["monotonic_ns"]
                .as_u64()
                .unwrap_or(origin)
                .saturating_sub(origin);
            let key = r["key_hex"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(|k| format!("   key 0x{k}"))
                .unwrap_or_default();
            lines.push(format!("+{}   {event}{key}", seconds(elapsed)));
        }
        if let Some(counts) = v["counts"].as_array() {
            lines.push("Operation         Result            Count".into());
            if counts.is_empty() {
                lines.push("No matching result counts.".into())
            }
            lines.extend(counts.iter().map(outcome_row));
        }
        if h.get("time_bucket").is_some() {
            lines.push(format!(
                "Completion-time intervals   {}",
                seconds(h["time_bucket"]["width_ns"].as_u64().unwrap_or(0))
            ));
            let origin = h["monotonic_ns"].as_u64().unwrap_or(0);
            if let Some(series) = v["time_buckets"].as_array() {
                for bucket in series {
                    let delta = |k: &str| {
                        seconds(bucket[k].as_u64().unwrap_or(origin).saturating_sub(origin))
                    };
                    lines.push(format!(
                        "+{} to +{}   Unclassified {}",
                        delta("start_ns"),
                        delta("end_ns"),
                        display(&bucket["unclassified"])
                    ));
                    lines.extend(
                        bucket["counts"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .map(outcome_row),
                    )
                }
            } else {
                lines.push("Interval counts unavailable.".into())
            }
        }
        lines.push(format!(
            "Window {}   Observed {}   Retained {}   Omitted {}   Lost {}   Tracking gaps {}",
            display(&c["status"]),
            display(&c["observed"]),
            display(&c["retained"]),
            display(&c["omitted"]),
            display(&c["lost"]),
            display(&c["gaps"])
        ));
        if let Some(end) = v["end"].as_object() {
            lines.extend(finish_label(h, &v["end"]));
            if let Some(msg) = end.get("error").and_then(Value::as_str) {
                lines.push(format!("Source error  {msg}"))
            }
        }
        for (k, label) in [
            ("output_drops", "Known output drops"),
            ("counter_gaps", "Counter gaps"),
            ("in_flight", "Calls in flight at stop"),
            ("read_errors", "Object read errors"),
            ("delete_stack_misses", "Unattributed delete calls"),
            (
                "consume_stack_misses",
                "Unattributed lookup-and-delete calls",
            ),
            ("bucket_reconciliation", "Time bins and source totals"),
            ("reconciliation", "Counts and retained events"),
            ("unreadable_tail_bytes", "Unfinished final bytes"),
        ] {
            if !c[k].is_null() {
                lines.push(format!("{label}  {}", display(&c[k])))
            }
        }
        for k in ["observes", "misses"] {
            for item in c[k].as_array().into_iter().flatten() {
                lines.push(format!(
                    "{}   {}",
                    if k == "observes" {
                        "Covers"
                    } else {
                        "Outside source"
                    },
                    display(item)
                ))
            }
        }
        return lines;
    }
    if v.get("metric").is_some() || v.get("header").is_some() {
        let h = v.get("window").unwrap_or(&v["header"]);
        let mut lines = vec![format!(
            "Map #{}   {}   {}",
            display(&h["map"]["id"]),
            display(&h["map"]["name"]),
            v.get("source")
                .and_then(Value::as_str)
                .unwrap_or("Kernel element count")
        )];
        let unit = v["unit"]
            .as_str()
            .or_else(|| h["unit"].as_str())
            .unwrap_or("");
        if v["metric"] != "cpumap-drops" {
            lines.push(format!(
                "Capacity   {} {unit}",
                display(&h["map"]["max_entries"])
            ))
        }
        if let Some(scope) = v["coverage"]["scope"].as_str() {
            lines.push(scope.to_owned())
        }
        for r in v["samples"].as_array().into_iter().flatten() {
            let elapsed = seconds(
                r.get("begin_ns")
                    .unwrap_or(&r["offset_ns"])
                    .as_u64()
                    .unwrap_or(0),
            );
            let value = if r["state"] == "unavailable" {
                format!("Unavailable · {}", display(&r["error"]))
            } else {
                format!(
                    "{} {unit}",
                    display(r.get("entries").unwrap_or(&r["value"]))
                )
            };
            lines.push(format!("+{elapsed}   {value}"));
        }
        if !v["missing_samples"].is_null() {
            lines.push(format!("Missing samples   {}", v["missing_samples"]))
        }
        if v.get("end").is_some() {
            if v["end"].is_null() {
                lines.push("Incomplete window · final totals unknown".into())
            } else {
                let e = &v["end"];
                lines.push(format!(
                    "{}   {} reads   {} unavailable   {} missed",
                    display(&e["finished_at"]),
                    display(&e["samples"]),
                    display(&e["unavailable"]),
                    display(&e["missed"])
                ))
            }
        }
        return lines;
    }
    crate::watch::lines(v)
}
