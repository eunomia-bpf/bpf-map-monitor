//! Stream the kernel window, keep a bounded ledger, and use the same validity rules as replay.
use anyhow::{ensure, Result};
use serde_json::Value;
use std::{
    fs::File,
    io::{self, Write},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

enum View {
    Events,
    Counts,
    Pressure(&'static str, &'static str),
}
pub(super) struct Stream {
    stopped: Arc<AtomicBool>,
    signal: signal_hook::SigId,
    file: Option<File>,
    stdout: bool,
    format: String,
    view: View,
    legacy: bool,
    start: u64,
    rows: Vec<Value>,
    bytes: usize,
}
impl Stream {
    pub fn begin(a: &crate::args::Args, ready: &Value) -> Result<Self> {
        let stopped = Arc::new(AtomicBool::new(false));
        let file = a
            .get("save")
            .or_else(|| a.get("out"))
            .map(|p| crate::storage::create_recording(std::path::Path::new(p)))
            .transpose()?;
        let legacy = a.route.first().is_some_and(|s| s == "maps");
        let signal =
            signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&stopped))?;
        let view = match ready["metric"].as_str() {
            Some("hash-members") => View::Pressure("Hash members", "entries"),
            Some("ring-backlog") => View::Pressure("Ring backlog", "bytes"),
            Some("cpumap-drops") => View::Pressure("CPU map enqueue drops", "packets"),
            _ if ready["mode"] == "stats"
                || ready["schema"] == "bpf-map-monitor/hash-endpoints/v1" =>
            {
                View::Counts
            }
            _ => View::Events,
        };
        let mut s = Self {
            stopped,
            signal,
            file,
            legacy,
            stdout: true,
            view,
            format: a
                .get("format")
                .unwrap_or(if legacy { "jsonl" } else { "text" })
                .to_owned(),
            start: ready["monotonic_ns"].as_u64().unwrap_or(0),
            rows: vec![],
            bytes: 0,
        };
        s.row(ready)?;
        if !matches!(s.view, View::Pressure(..)) {
            let subject = ready["map"]["id"].as_u64().map_or_else(
                || {
                    format!(
                        "Host {}",
                        super::linux::safe_name(ready["node"].as_str().unwrap_or("").as_bytes())
                    )
                },
                |id| format!("map #{id}"),
            );
            eprintln!(
                "READY · {subject} · {}",
                ready["source"].as_str().unwrap_or("")
            );
            eprintln!("{}", ready["scope"].as_str().unwrap_or(""));
            if let Some(ops) = ready["supported_operations"].as_array() {
                eprintln!(
                    "Enabled operations  {}",
                    ops.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
        }
        Ok(s)
    }
    pub fn stopped(&self) -> bool {
        self.interrupted() || (!self.stdout && self.file.is_none())
    }
    pub fn interrupted(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }
    pub fn row(&mut self, v: &Value) -> Result<()> {
        let json = serde_json::to_string(v)?;
        self.bytes += json.len() + 1;
        ensure!(
            self.bytes <= 16 * 1024 * 1024 && json.len() < 2 * 1024 * 1024,
            "Recording exceeds the size limit."
        );
        if let Some(f) = &mut self.file {
            writeln!(f, "{json}")?;
        }
        let display = match self.format.as_str() {
            "jsonl" if !(self.legacy && self.file.is_some()) => Some(json),
            "text" => self.line(v),
            _ => None,
        };
        self.rows.push(v.clone());
        if let Some(line) = display {
            self.print(&line)?;
        }
        Ok(())
    }
    fn line(&self, v: &Value) -> Option<String> {
        let s = |k: &str| v[k].as_str().unwrap_or("");
        if let View::Pressure(title, unit) = self.view {
            return match s("record") {
                "ready" => {
                    let map = &v["map"];
                    let mut line = format!(
                        "{title}  ·  #{}  {} ({})",
                        map["id"],
                        map["name"].as_str().unwrap_or(""),
                        map["type"].as_str().unwrap_or("")
                    );
                    if v["metric"] != "cpumap-drops" {
                        line.push_str(&format!("\nCapacity  {} {unit}", map["max_entries"]));
                    }
                    Some(line)
                }
                "sample" => Some(format!(
                    "{:7.3}s  {}",
                    v["begin_ns"].as_u64().unwrap_or(0) as f64 / 1e9,
                    v["value"].as_u64().map_or_else(
                        || format!("Unavailable  {}", s("error")),
                        |v| format!("{v} {unit}")
                    )
                )),
                "end" => Some(format!(
                    "End  {}  ·  {} reads  ·  {} unavailable  ·  {} missed",
                    s("reason"),
                    v["samples"],
                    v["unavailable"],
                    v["missed"]
                )),
                _ => None,
            };
        }
        if s("record") != "event" {
            return None;
        }
        let time = v["monotonic_ns"]
            .as_u64()
            .unwrap_or(self.start)
            .saturating_sub(self.start) as f64
            / 1e9;
        let body = if v.get("action").is_some() {
            format!(
                "{}  #{}  {}  {}",
                s("action"),
                v["id"],
                s("name"),
                s("type")
            )
        } else if v.get("slot").is_some() {
            let state = |side: &str| {
                let id = format!("{side}_id");
                v[&id].as_u64().map_or_else(
                    || {
                        v[format!("{side}_state")]
                            .as_str()
                            .unwrap_or("unknown")
                            .to_owned()
                    },
                    |id| format!("#{id}"),
                )
            };
            format!(
                "index {}  {}  {} → {}  result {}",
                v["slot"],
                s("operation"),
                state("old"),
                state("new"),
                v["result"]
            )
        } else {
            format!(
                "{}  result {}{}",
                s("operation"),
                v["result"],
                v["key_hex"]
                    .as_str()
                    .map_or_else(String::new, |k| format!("  key {k}"))
            )
        };
        Some(format!(
            "{time:+.6}s  {body}  PID {}  {}",
            v["task_pid"],
            s("task_comm")
        ))
    }
    fn print(&mut self, line: &str) -> Result<()> {
        if self.stdout {
            let mut out = io::stdout().lock();
            if let Err(e) = writeln!(out, "{line}").and_then(|_| out.flush()) {
                if e.kind() == io::ErrorKind::BrokenPipe {
                    self.stdout = false;
                } else {
                    return Err(e.into());
                }
            }
        }
        Ok(())
    }
    pub fn finish(&mut self, a: &crate::args::Args) -> Result<i32> {
        if !self.stdout && self.file.is_none() {
            return Ok(0);
        }
        let (data, status) = crate::records::summarize(a, &self.rows)?;
        match self.format.as_str() {
            "json" => self.print(&serde_json::to_string(&data)?)?,
            "text" if matches!(self.view, View::Counts) => crate::records::print_report(a, &data)?,
            _ => (),
        }
        if let View::Events = self.view {
            let end = self.rows.last().unwrap();
            let num = |key: &str| {
                end[key]
                    .as_u64()
                    .map_or_else(|| "unknown".into(), |n| n.to_string())
            };
            eprintln!(
                "Retained {} · omitted {} · lost {} · tracking gaps {}",
                num("events"),
                num("omitted"),
                num("lost"),
                num("tracking_gaps")
            );
            for (field, label) in [
                ("output_drops", "Output drops"),
                ("delete_stack_misses", "Unattributed deletions"),
                (
                    "consume_stack_misses",
                    "Unattributed lookup-and-delete calls",
                ),
                ("stats_drops", "Unclassified returns"),
                ("in_flight", "Calls still in flight"),
                ("read_errors", "Object identity read errors"),
            ] {
                if let Some(n) = end[field].as_u64().filter(|n| *n > 0) {
                    eprintln!("{label}  {n}");
                }
            }
            if let Some(s) = end["error"].as_str() {
                eprintln!("Source error  {s}");
            }
        }
        Ok(if self.interrupted() { 130 } else { status })
    }
}
impl Drop for Stream {
    fn drop(&mut self) {
        signal_hook::low_level::unregister(self.signal);
    }
}
