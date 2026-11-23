//! Collect in a child of the same executable, so slow kernel scans and output
//! backpressure never hold the terminal's input loop.
use super::*;
use std::{
    fs::File,
    io::Read,
    process::{Child, Command, Stdio},
};
pub(super) struct Job {
    pub title: String,
    pub recording: Option<PathBuf>,
    pub path: PathBuf,
    err: PathBuf,
    _dir: tempfile::TempDir,
    _map: Option<std::os::fd::OwnedFd>,
    child: Option<Child>,
    pub status: Option<i32>,
    pub stopped: bool,
    pub held_view: bool,
    pub saved: bool,
    seen: Option<(bool, u64, u64, u64)>,
}
impl Job {
    pub fn launch(
        title: &str,
        mut argv: Vec<String>,
        record: bool,
        held: Option<std::os::fd::OwnedFd>,
    ) -> Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix("bpf-map-monitor-")
            .tempdir()?;
        // /tmp can be a symlink on non-Linux replay hosts.
        let base = dir.path().canonicalize()?;
        let path = base.join("output");
        let err = base.join("diagnostic");
        let recording = record.then(|| base.join("window.jsonl"));
        if let Some(p) = &recording {
            argv.extend(["--save".into(), p.to_string_lossy().into_owned()]);
        }
        let child = Command::new(std::env::current_exe()?)
            .args(argv)
            .stdin(Stdio::null())
            .stdout(File::create(&path)?)
            .stderr(File::create(&err)?)
            .spawn()?;
        Ok(Self {
            _map: held,
            title: title.into(),
            recording,
            path,
            err,
            _dir: dir,
            child: Some(child),
            status: None,
            stopped: false,
            held_view: false,
            saved: false,
            seen: None,
        })
    }
    pub fn tick(&mut self) -> Result<bool> {
        let Some(child) = self.child.as_mut() else {
            return Ok(false);
        };
        if let Some(status) = child.try_wait()? {
            self.status = Some(status.code().unwrap_or(1));
            self.child = None;
            self._map = None;
            return Ok(true);
        }
        if std::fs::metadata(&self.path).is_ok_and(|m| m.len() > 32 * 1024 * 1024) {
            self.stop();
        }
        Ok(false)
    }
    pub fn stop(&mut self) {
        if let Some(child) = &self.child {
            if !self.stopped {
                self.stopped = true;
                // Signals are sent only to this process's unreaped child.
                unsafe {
                    libc::kill(child.id() as libc::pid_t, libc::SIGINT);
                }
            }
        }
    }
    pub fn changed(&mut self) -> bool {
        let len = |p: &Path| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        let key = (
            self.status.is_some(),
            len(&self.path),
            len(&self.err),
            self.recording.as_ref().map_or(0, |p| len(p)),
        );
        if self.seen == Some(key) {
            false
        } else {
            self.seen = Some(key);
            true
        }
    }
    pub fn window(&self) -> Result<(Vec<String>, Vec<Value>)> {
        if let Some(p) = &self.recording {
            if p.exists() {
                // The collector publishes complete JSON Lines. A reader may arrive
                // between exclusive creation and the first complete header.
                if self.status.is_none() && std::fs::metadata(p)?.len() == 0 {
                    return Ok((vec!["Waiting for the source…".into()], vec![]));
                }
                return match records::file_report(p) {
                    Ok((report, _)) => Ok(recording(&report, self.status.is_none())),
                    Err(e) => Ok((vec![format!("Recording unavailable · {e:#}")], vec![])),
                };
            }
        }
        let read = |p: &Path| -> Result<String> {
            let mut s = String::new();
            File::open(p)?
                .take(4 * 1024 * 1024)
                .read_to_string(&mut s)?;
            Ok(s)
        };
        let raw = read(&self.path)?;
        let err = read(&self.err)?;
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            if v.get("key_hex").is_some() || v.get("keys_hex").is_some() {
                return Ok(values(&v));
            }
            let mut lines =
                crate::native::detail_lines(&v).unwrap_or_else(|| crate::records::lines(&v));
            if lines.is_empty() {
                lines = pretty(&v)
            }
            return Ok((lines, vec![]));
        }
        let mut lines: Vec<String> = raw.lines().chain(err.lines()).map(str::to_owned).collect();
        if lines.is_empty() {
            lines.push(
                if self.status.is_some() {
                    "No records."
                } else {
                    "Waiting for the source…"
                }
                .into(),
            );
        }
        Ok((lines, vec![]))
    }
}
impl Drop for Job {
    fn drop(&mut self) {
        self.stop();
        if let Some(child) = self.child.as_mut() {
            for _ in 0..25 {
                if child.try_wait().ok().flatten().is_some() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
// One object per selectable line. Enter opens the same source record that supplied the label.
pub(super) fn recording(report: &Value, running: bool) -> (Vec<String>, Vec<Value>) {
    if let Some(events) = report["events"]
        .as_array()
        .filter(|_| report["ready"].is_object())
    {
        return event_window(report, events, running);
    }
    let lines = records::lines(report);
    let series = report["samples"]
        .as_array()
        .or(report["intervals"].as_array());
    let Some(series) = series else {
        return (lines, Vec::new());
    };

    // Keep the shared CLI rendering of gauges, watches and producer counters.
    // A sample has one display line, which can be opened for its complete value.
    let mut objects = Vec::with_capacity(lines.len());
    if report.get("metric").is_some() || report.get("header").is_some() {
        let header = report.get("window").unwrap_or(&report["header"]);
        objects.push(header["map"].clone());
        if report["metric"] != "cpumap-drops" {
            objects.push(header["map"]["max_entries"].clone());
        }
        if report["coverage"]["scope"].is_string() {
            objects.push(report["coverage"]["scope"].clone());
        }
        objects.extend(series.iter().cloned());
        if !report["missing_samples"].is_null() {
            objects.push(report["missing_samples"].clone());
        }
        if let Some(end) = report.get("end") {
            objects.push(end.clone());
        }
    } else {
        if !report["ready"].is_null() {
            objects.push(report["ready"].clone());
        } else if report.get("key_hex").is_some() {
            objects.push(json!({"map": report["map"], "key_hex": report["key_hex"]}));
        }
        objects.extend(series.iter().cloned());
        if report["comparison"].is_string() {
            objects.push(report["comparison"].clone());
        }
        if let Some(end) = report.get("end") {
            objects.push(end.clone());
        }
        if report["summary"].is_object() {
            objects.push(report["summary"].clone());
        }
    }
    (lines, objects)
}

fn event_window(report: &Value, events: &[Value], running: bool) -> (Vec<String>, Vec<Value>) {
    let ready = &report["ready"];
    let coverage = &report["coverage"];
    let end = &report["end"];
    let mut rows = Vec::<(String, Value)>::new();
    let mut add = |text: String, raw: &Value| rows.push((text, raw.clone()));
    let number = |v: &Value| {
        v.as_u64()
            .map_or_else(|| "unknown".to_owned(), |n| n.to_string())
    };
    add(
        format!(
            "{}  {}",
            if running { "READY" } else { "Source" },
            coverage["title"]
                .as_str()
                .or(ready["source"].as_str())
                .unwrap_or("Map recording")
        ),
        ready,
    );
    if ready["map"].is_object() {
        add(
            format!(
                "Map #{}  {}  {}",
                ready["map"]["id"],
                name(&ready["map"]),
                show(&ready["map"]["type"])
            ),
            &ready["map"],
        );
    } else {
        add(format!("Host  {}", show(&ready["node"])), &ready["node"]);
    }
    let counts_only = coverage["detail_mode"] == "counters";
    let detail = if counts_only {
        "count window".to_owned()
    } else {
        format!("{} events", events.len())
    };
    if end.is_object() {
        let loss = if counts_only {
            String::new()
        } else {
            format!(" · {} lost", number(&end["lost"]))
        };
        add(
            format!("End  {} · {detail}{loss}", show(&end["reason"])),
            &json!({"reason":end["reason"],"lost":end["lost"],"received":end["received"]}),
        );
    } else {
        add(
            if running {
                format!("Recording  {detail}")
            } else {
                format!("Partial window  ·  {detail}")
            },
            &json!({"events":events.len(),"running":running}),
        );
    }
    let state = if end.is_null() {
        if running {
            "collecting"
        } else {
            "final totals unknown"
        }
    } else {
        coverage["status"].as_str().unwrap_or("unknown")
    };
    add(format!("Coverage  {state}"), &json!({"status":state}));
    if let Some(error) = end["error"].as_str() {
        add(format!("Source error  {error}"), &end["error"]);
    }
    if end.is_object() && coverage["status"] != "settled" {
        for (field, title) in [
            ("omitted", "Omitted"),
            ("output_drops", "Output drops"),
            ("gaps", "Tracking gaps"),
            ("in_flight", "In flight"),
            ("read_errors", "Identity read errors"),
            ("delete_stack_misses", "Unattributed deletions"),
            ("consume_stack_misses", "Unattributed removals"),
            ("counter_gaps", "Unclassified returns"),
        ] {
            if coverage[field].as_u64().is_some_and(|n| n > 0) {
                add(format!("{title}  {}", coverage[field]), &coverage[field]);
            }
        }
    }
    for e in events {
        let text = if let Some(action) = e["action"].as_str() {
            format!("{action}  #{}  {}  {}", e["id"], name(e), show(&e["type"]))
        } else if let Some(slot) = e["slot"].as_u64() {
            let side = |state: &str, id: &str| {
                e[id]
                    .as_u64()
                    .map_or_else(|| show(&e[state]), |n| format!("#{n}"))
            };
            format!(
                "slot {slot}  {} → {}  {}",
                side("old_state", "old_id"),
                side("new_state", "new_id"),
                show(&e["operation"])
            )
        } else {
            format!(
                "{}  {}  PID {}  {}",
                show(&e["operation"]),
                result_label(e),
                show(&e["task_pid"]),
                show(&e["task_comm"])
            )
        };
        add(text, e);
    }
    if let Some(counts) = report["counts"].as_array() {
        add(
            if counts.is_empty() {
                "Counts  ·  no qualified returns".into()
            } else {
                "Counts  ·  operation and result".into()
            },
            &json!({"groups":counts.len()}),
        );
        for c in counts {
            add(outcome(c), c);
        }
    } else if counts_only {
        add(
            if running {
                "Counts available at end".into()
            } else {
                "Final counts unknown".into()
            },
            &coverage["detail_mode"],
        );
    }
    if ready["time_bucket"].is_object() {
        add(
            format!(
                "Intervals  ·  {} per bin",
                duration(ready["time_bucket"]["width_ns"].as_u64().unwrap_or(0))
            ),
            &ready["time_bucket"],
        );
        let origin = ready["monotonic_ns"].as_u64().unwrap_or(0);
        if let Some(buckets) = report["time_buckets"].as_array() {
            for b in buckets {
                let time = |field: &str| {
                    duration(b[field].as_u64().unwrap_or(origin).saturating_sub(origin))
                };
                add(
                    format!("+{} to +{}", time("start_ns"), time("end_ns")),
                    &json!({"start_ns":b["start_ns"],"end_ns":b["end_ns"]}),
                );
                if let Some(values) = b["counts"].as_array() {
                    if values.is_empty() {
                        add("  No qualified returns".into(), &b["counts"]);
                    }
                    for c in values {
                        add(format!("  {}", outcome(c)), c);
                    }
                }
                if b["unclassified"].as_u64().is_some_and(|n| n > 0) {
                    add(
                        format!("  Unclassified  {}", b["unclassified"]),
                        &b["unclassified"],
                    );
                }
            }
        } else if !running {
            add("Interval totals unknown".into(), &ready["time_bucket"]);
        }
    }
    for (key, label) in [("observes", "Covers"), ("misses", "Outside source")] {
        for explanation in coverage[key].as_array().into_iter().flatten() {
            if let Some(s) = explanation.as_str() {
                add(format!("{label}  {s}"), explanation);
            }
        }
    }
    rows.into_iter().unzip()
}
fn result_label(v: &Value) -> String {
    if let Some(outcome) = v["outcome"].as_str().filter(|o| *o != "error") {
        return outcome.to_owned();
    }
    match v["result"].as_i64() {
        Some(0) => "ok".into(),
        Some(n) => format!("return {n}"),
        None => "unknown result".into(),
    }
}
fn outcome(v: &Value) -> String {
    format!(
        "{}  {}  {}",
        show(&v["count"]),
        show(&v["operation"]),
        result_label(v)
    )
}
fn duration(ns: u64) -> String {
    if ns % 1_000_000_000 == 0 {
        format!("{}s", ns / 1_000_000_000)
    } else if ns % 1_000_000 == 0 {
        format!("{}ms", ns / 1_000_000)
    } else {
        format!("{:.6}s", ns as f64 / 1e9)
    }
}
pub(super) fn values(v: &Value) -> (Vec<String>, Vec<Value>) {
    if let Some(keys) = v["keys_hex"].as_array() {
        let lines = keys.iter().map(|k| format!("Key  0x{}", show(k))).collect();
        return (
            lines,
            keys.iter()
                .map(|k| json!({"key_hex":k,"map":{"id":v["map"]["id"]}}))
                .collect(),
        );
    }
    let mut lines = vec![
        format!("Map #{}  {}", v["map"]["id"], name(&v["map"])),
        format!("Key    0x{}", show(&v["key_hex"])),
    ];
    let mut objects = vec![v["map"].clone(), v["key_hex"].clone()];
    for (n, r) in v["samples"].as_array().into_iter().flatten().enumerate() {
        let mut add = |line: String, field: &Value| {
            lines.push(line);
            objects.push(field.clone());
        };
        add(
            format!("Read {}   {}", n + 1, show(&r["state"])),
            &r["state"],
        );
        if let Some(hex) = r["value_hex"].as_str() {
            add(
                format!("Value  0x{}", layout::clip(hex, 24)),
                &r["value_hex"],
            );
        }
        if let Some(o) = r.get("referenced_object") {
            add(format!("Target  {} #{}", show(&o["kind"]), o["id"]), o);
        }
        for cpu in r["cpu_values"].as_array().into_iter().flatten() {
            add(
                format!(
                    "CPU {}   0x{}",
                    cpu["cpu"],
                    layout::clip(&show(&cpu["hex"]), 24)
                ),
                &json!({"cpu":cpu["cpu"],"hex":cpu["hex"]}),
            );
        }
        if let Some(err) = r["error"].as_str() {
            add(err.to_owned(), &r["error"]);
        }
        add(
            format!("Time   {}", show(&r["finished_at"])),
            &r["finished_at"],
        );
    }
    if let Some(s) = v["comparison"].as_str() {
        lines.push(format!("Comparison  {s}"));
        objects.push(v["comparison"].clone());
    }
    (lines, objects)
}
pub(super) fn details(v: &Value, w: usize) -> Vec<String> {
    fn visit(out: &mut Vec<String>, v: &Value, key: &str, w: usize) {
        match v {
            Value::Object(m) => {
                if !key.is_empty() {
                    out.push(key.replace('_', " "));
                }
                for (k, val) in m {
                    visit(out, val, k, w)
                }
            }
            Value::Array(a) => {
                out.push(key.replace('_', " "));
                for (i, val) in a.iter().enumerate() {
                    visit(out, val, &format!("[{i}]"), w)
                }
            }
            _ => {
                let value = show(v);
                let label = key.replace('_', " ");
                let line = if key.is_empty() {
                    value.clone()
                } else {
                    format!("{label}  {value}")
                };
                if unicode_width::UnicodeWidthStr::width(line.as_str()) <= w {
                    out.push(line)
                } else {
                    if !label.is_empty() {
                        out.push(label)
                    }
                    let mut row = String::from("  ");
                    let mut used = 2;
                    for c in layout::clean(&value).chars() {
                        let width = unicode_width::UnicodeWidthChar::width(c).unwrap_or(0);
                        if used + width > w {
                            out.push(row);
                            row = String::from("  ");
                            used = 2;
                        }
                        row.push(c);
                        used += width;
                    }
                    out.push(row);
                }
            }
        }
    }
    let mut out = vec![];
    visit(&mut out, v, "", w.max(8));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(file: &str) -> Value {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(file);
        records::file_report(&path).unwrap().0
    }

    #[test]
    fn per_cpu_read_rows_retain_only_the_selected_cpu_value() {
        let cpus: Vec<_> = (0..8192)
            .map(|cpu| json!({"cpu":cpu, "hex":"0102030405060708"}))
            .collect();
        let point = json!({"map":{"id":11}, "key_hex":"00000000",
            "samples":[{"state":"present","cpu_values":cpus,"finished_at":"12:34"}]});
        let (lines, raw) = values(&point);
        assert_eq!(lines.len(), raw.len());
        assert_eq!(raw.len(), 8196);
        assert_eq!(raw[3], cpus[0]);
        assert_eq!(raw[8194], cpus[8191]);
        assert_eq!(raw.last().unwrap(), "12:34");
        assert!(
            serde_json::to_vec(&raw).unwrap().len() <= serde_json::to_vec(&point).unwrap().len()
        );
    }

    #[test]
    fn reopening_slot_events_shows_both_ids_and_preserves_the_selected_record() {
        let report = fixture("slot.jsonl");
        let (lines, raw) = recording(&report, false);
        assert_eq!(lines.len(), raw.len());
        let n = raw
            .iter()
            .position(|v| v["record"] == "event" && v["old_id"].is_u64() && v["new_id"].is_u64())
            .unwrap();
        assert!(lines[n].contains(&format!("#{} → #{}", raw[n]["old_id"], raw[n]["new_id"])));
        assert!(lines.iter().any(|s| s.starts_with("Outside source")));
    }

    #[test]
    fn open_and_truncated_windows_do_not_claim_zero_loss_or_final_totals() {
        let mut report = fixture("lifecycle.jsonl");
        report["end"] = Value::Null;
        report["coverage"]["status"] = json!("open");
        let (lines, _) = recording(&report, false);
        assert!(lines.iter().any(|s| s.contains("final totals unknown")));
        assert!(lines.iter().all(|s| !s.contains("0 lost")));
        assert!(recording(&report, true)
            .0
            .iter()
            .any(|s| s.starts_with("Recording ")));
    }

    #[test]
    fn count_and_time_interval_lines_select_the_underlying_counts() {
        let mut report = fixture("syscall-counts.jsonl");
        let c = json!({"operation":"update","result":-2,"count":3});
        let start = report["ready"]["monotonic_ns"].as_u64().unwrap();
        report["ready"]["time_bucket"] = json!({"width_ns":250_000_000});
        report["time_buckets"] =
            json!([{"start_ns":start,"end_ns":start+250_000_000,"counts":[c],"unclassified":1}]);
        let (lines, raw) = recording(&report, false);
        assert!(lines.iter().any(|s| s.contains("250ms")));
        let n = lines
            .iter()
            .position(|s| s == "  3  update  return -2")
            .unwrap();
        assert_eq!(raw[n], c);
        assert!(lines.iter().any(|s| s == "  Unclassified  1"));
    }
}
