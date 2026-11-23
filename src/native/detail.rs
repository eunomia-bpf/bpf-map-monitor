//! Bounded text views shared by live and saved point measurements.
use super::display;
use serde_json::Value;
use std::collections::BTreeMap;

fn preview(value: &Value, shortened: &mut bool) -> String {
    let text = value.as_str().unwrap_or("");
    if text.len() > 32 && text.is_ascii() {
        *shortened = true;
        format!("{}… ({} bytes)", &text[..32], text.len() / 2)
    } else {
        display(value)
    }
}
fn difference(lines: &mut Vec<String>, first: Option<&str>, last: Option<&str>) {
    let (Some(first), Some(last)) = (first, last) else {
        return;
    };
    if !first.is_ascii() || !last.is_ascii() {
        return;
    }
    for (offset, (a, b)) in first
        .as_bytes()
        .chunks_exact(2)
        .zip(last.as_bytes().chunks_exact(2))
        .enumerate()
    {
        if a != b {
            lines.push(format!(
                "    First differing byte [{offset}]  {} -> {}",
                String::from_utf8_lossy(a),
                String::from_utf8_lossy(b)
            ));
            return;
        }
    }
}
fn samples(v: &Value, reads: &[Value], lines: &mut Vec<String>) {
    let mut shortened = false;
    lines.push(format!("Key  {}", preview(&v["key_hex"], &mut shortened)));
    let changed = v["changed_cpus"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let first = reads.first().unwrap_or(&Value::Null);
    let slots = |r: &Value| {
        r["cpu_values"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|s| (s["cpu"].as_u64().unwrap_or_default(), s["hex"].clone()))
            .collect::<BTreeMap<_, _>>()
    };
    let first_cpus = slots(first);
    for (i, s) in reads.iter().enumerate() {
        lines.push(format!(
            "Read {}  {}  {}",
            i + 1,
            display(&s["state"]),
            display(&s["finished_at"])
        ));
        if let Some(err) = s.get("error") {
            lines.push(format!("  {}", display(err)));
            continue;
        }
        if let Some(b) = s.get("value_hex") {
            if let Some(r) = s.get("referenced_object") {
                lines.push(format!("  Target {} #{}", display(&r["kind"]), r["id"]));
            }
            lines.push(format!("  Value  {}", preview(b, &mut shortened)));
            if i > 0 {
                difference(lines, first["value_hex"].as_str(), b.as_str());
            }
        } else if s["cpu_values"].is_array() {
            let cpus = slots(s);
            let mut ids = changed
                .iter()
                .filter_map(Value::as_u64)
                .take(4)
                .collect::<Vec<_>>();
            for cpu in cpus.keys() {
                if ids.len() >= 4 {
                    break;
                }
                if !ids.contains(cpu) {
                    ids.push(*cpu);
                }
            }
            for id in &ids {
                if let Some(b) = cpus.get(id) {
                    lines.push(format!("  CPU {id}  {}", preview(b, &mut shortened)));
                    if i > 0 {
                        difference(
                            lines,
                            first_cpus.get(id).and_then(Value::as_str),
                            b.as_str(),
                        );
                    }
                }
            }
            if ids.len() < cpus.len() {
                lines.push(format!(
                    "  Showing {} of {} CPU slots",
                    ids.len(),
                    cpus.len()
                ));
                shortened = true;
            }
        }
    }
    if let Some(state) = v.get("comparison") {
        let suffix = if changed.is_empty() {
            String::new()
        } else {
            format!(" on {}/{} CPU slots", changed.len(), first_cpus.len())
        };
        lines.push(format!("At the two reads  {}{suffix}", display(state)));
    }
    if shortened {
        lines.push("Use --json to print every byte and CPU slot.".into());
    }
}
fn holders(v: &Value, rows: &[Value]) -> Vec<String> {
    let c = &v["coverage"];
    let target = if let Some(pid) = v["scope"]["pid"].as_u64() {
        format!("PID {pid}")
    } else if let Some(id) = v["scope"]["map_id"].as_u64() {
        format!("Map #{id}")
    } else {
        "Visible processes".into()
    };
    let mut out = vec![
        format!("Node  {}", display(&v["node"])),
        format!("Scan target  {target}"),
        format!(
            "Window  {} to {}",
            display(&v["started_at"]),
            display(&v["finished_at"])
        ),
        format!("PID namespace  {}", display(&v["pid_namespace"])),
        format!(
            "Coverage  {} ({})",
            display(&v["status"]),
            display(&c["stop_reason"])
        ),
        format!(
            "Processes checked  {}/{}",
            c["processes_scanned"], c["processes_seen"]
        ),
        format!(
            "Descriptors checked  {}/{}",
            c["fds_checked"], c["fds_seen"]
        ),
    ];
    if v["procfs_hidepid"] != "0" {
        out.push(format!(
            "procfs hidepid policy  {}",
            display(&v["procfs_hidepid"])
        ));
    }
    for (name, label) in [("processes", "Processes"), ("fds", "Descriptors")] {
        let gaps = ["denied", "vanished", "unreadable"]
            .iter()
            .filter_map(|cause| {
                c[format!("{name}_{cause}")]
                    .as_u64()
                    .filter(|n| *n > 0)
                    .map(|n| format!("{n} {cause}"))
            })
            .collect::<Vec<_>>();
        if !gaps.is_empty() {
            out.push(format!("{label} skipped  {}", gaps.join(", ")));
        }
    }
    if rows.is_empty() {
        out.push(
            if v["status"] == "ok" {
                "No matching direct map FDs in the scanned tables."
            } else {
                "No matching map FDs confirmed. Scan coverage is incomplete."
            }
            .into(),
        );
        return out;
    }
    out.push("MAP ID   PID       PROCESS          FD (OPEN MODE)".into());
    for r in rows {
        let fds = r["fds"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|fd| {
                let mode = match (
                    r["fd_flags"][fd.to_string()].as_u64(),
                    v["fdinfo_o_path"].as_u64(),
                ) {
                    (Some(fl), Some(path)) if fl & path != 0 => "path-only",
                    (Some(fl), Some(_)) => {
                        ["read-only", "write-only", "read-write", "unknown"][(fl & 3) as usize]
                    }
                    _ => "unknown",
                };
                format!("{fd} ({mode})")
            })
            .collect::<Vec<_>>()
            .join(", ");
        out.push(format!(
            "{:<8} {:<9} {:<16} {fds}",
            display(&r["map_id"]),
            display(&r["pid"]),
            display(&r["comm"])
        ));
    }
    out
}
pub fn detail_lines(v: &Value) -> Option<Vec<String>> {
    if let Some(rows) = v["holders"].as_array() {
        return Some(holders(v, rows));
    }
    let m = &v["map"];
    let mut out = vec![];
    if m.is_object() {
        out.push(format!(
            "Map #{}  {}  {}",
            m["id"],
            m["name"]
                .as_str()
                .filter(|n| !n.is_empty())
                .map(|_| display(&m["name"]))
                .unwrap_or_else(|| "(unnamed)".into()),
            display(&m["type"])
        ));
        if let Some(path) = m.get("pin_path") {
            out.push(format!("Opened pin  {}", display(path)));
        }
    }
    if v["policy"].is_object() {
        let p = &v["policy"];
        let mode = match p["program_value_access"].as_str() {
            Some("no-program-access-flag") => "no read-only or write-only flag",
            Some("read-only") => "read-only (BPF_F_RDONLY_PROG)",
            Some("write-only") => "write-only (BPF_F_WRONLY_PROG)",
            Some("conflicting") => "conflicting access flags",
            _ => "unknown",
        };
        let freeze = match p["userspace_freeze"].as_str() {
            Some("frozen") => "frozen",
            Some("not-frozen") => "not frozen at this read",
            Some("reported-zero") => "reported zero, unverified",
            _ => "unknown",
        };
        out.extend([
            format!("BPF program values  {mode}"),
            format!("Userspace freeze    {freeze}"),
            format!(
                "Map flags           {}",
                p["map_flags"]
                    .as_u64()
                    .map(|f| format!("{f:#x}"))
                    .unwrap_or_else(|| "unknown".into())
            ),
            format!("Read                {}", display(&v["finished_at"])),
        ]);
    } else if v.get("binding").is_some() {
        out.extend([
            format!("Pin  {}", display(&v["path"])),
            format!("Binding  {}", display(&v["binding"])),
            format!(
                "Window  {} to {}",
                display(&v["window"]["started_at"]),
                display(&v["window"]["finished_at"])
            ),
        ]);
        if v["binding"] == "different-id" {
            out.push(format!(
                "Expected map #{}, opened map #{}",
                v["expected_map_id"], m["id"]
            ));
        }
        if let Some(s) = v["source"].get("reason") {
            out.push(display(s));
        }
        if v["scope_verified"] != true {
            out.push("Scope could not be verified.".into());
        }
    } else if v["key_hex"].is_string() {
        samples(v, v["samples"].as_array()?, &mut out);
    } else if v.get("distinct_keys_seen").is_some() {
        if let Some(keys) = v["keys_hex"].as_array().filter(|k| !k.is_empty()) {
            out.push("Keys in kernel walk order (hex)".into());
            out.extend(keys.iter().map(display));
            let pin = m["pin_path"]
                .as_str()
                .map(|p| {
                    if p.chars().any(char::is_control) {
                        out.push(
                            "Set PIN to the original pin path before running the command.".into(),
                        );
                        " --pin=\"$PIN\"".into()
                    } else {
                        format!(" --pin='{}'", p.replace('\'', "'\\''"))
                    }
                })
                .unwrap_or_default();
            out.push("Read a listed key".into());
            out.push(format!(
                "bpf-map-monitor read --map {}{pin} --key-hex {}",
                m["id"],
                display(&keys[0])
            ));
        }
        out.extend([
            format!(
                "Distinct keys seen  {}    Configured capacity  {} keys",
                v["distinct_keys_seen"], m["max_entries"]
            ),
            format!(
                "Stop  {}    Calls  {}/{}    Repeat visits  {}",
                display(&v["stop"]),
                v["calls"],
                v["step_limit"],
                v["repeat_visits"]
            ),
            format!(
                "Window  {} to {}",
                display(&v["started_at"]),
                display(&v["finished_at"])
            ),
        ]);
        if let Some(e) = v.get("error") {
            out.push(display(e));
        }
    } else {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn wide_values_and_sparse_changes() {
        let a = json!({"cpu":7,"hex":"ab".repeat(32)});
        let b = json!({"cpu":7,"hex":"cd".repeat(32)});
        let v = json!({"key_hex":"00","changed_cpus":[7],"samples":[{"state":"present","cpu_values":[a]},{"state":"present","cpu_values":[b]}],"comparison":"different bytes"});
        let text = detail_lines(&v).unwrap().join("\n");
        assert!(text.contains("First differing byte [0]  ab -> cd"));
        assert!(text.contains("1/1 CPU slots"));
        assert!(text.contains("… (32 bytes)"));
    }
}
