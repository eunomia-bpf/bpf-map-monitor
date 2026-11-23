//! A key watch holds one map descriptor for the whole observation window.
use crate::args::Args;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::{
    io::Write,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
mod counter;
mod validate;
use counter::Field;
const SCHEMA: &str = "bpf-map-monitor/key-watch/v1";
const COUNTER: &str = "bpf-map-monitor/application-counter/v1";
fn uint(v: &Value, k: &str) -> Result<u64> {
    v[k].as_u64()
        .with_context(|| format!("Expected unsigned {k}."))
}
fn unhex(s: &str) -> Result<Vec<u8>> {
    ensure!(
        s.is_ascii() && s.len() % 2 == 0,
        "Expected hexadecimal bytes."
    );
    (0..s.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&s[i..i + 2], 16)?))
        .collect()
}
fn array(kind: &Value) -> bool {
    matches!(
        kind.as_str(),
        Some("array" | "prog_array" | "array_of_maps" | "percpu_array")
    )
}
fn per_cpu(kind: &Value) -> bool {
    matches!(
        kind.as_str(),
        Some("percpu_array" | "percpu_hash" | "lru_percpu_hash")
    )
}
fn reference(kind: &Value) -> Option<&'static str> {
    match kind.as_str() {
        Some("prog_array") => Some("program"),
        Some("array_of_maps" | "hash_of_maps") => Some("map"),
        _ => None,
    }
}
fn status(end: &Value) -> i32 {
    i32::from(
        end.is_null()
            || ["missed_intervals", "unavailable", "omitted"]
                .iter()
                .any(|k| end[*k] != 0),
    )
}
fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}
fn text(v: &Value) -> String {
    v.as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| v.to_string())
}
fn line(r: &Value) -> String {
    match r["record"].as_str() {
        Some("ready") => format!(
            "Map #{} {}  ·  {}  ·  key 0x{}",
            r["map"]["id"],
            text(&r["map"]["name"]),
            text(&r["map"]["type"]),
            text(&r["key_hex"])
        ),
        Some("end") => format!(
            "{} samples  ·  {} missed  ·  {} unavailable  ·  {} omitted",
            r["samples"], r["missed_intervals"], r["unavailable"], r["omitted"]
        ),
        Some("summary") => format!(
            "{} measured intervals  ·  {} baselines  ·  {} unusable reads",
            r["measured_intervals"], r["baseline_reads"], r["unusable_reads"]
        ),
        Some("interval") => format!(
            "{}  {}  {}",
            text(&r["started_at"]),
            text(&r["state"]),
            if r["state"] == "measured" {
                format!("+{}  ({}/s)", r["delta"], r["rate_per_second"])
            } else {
                text(&r["value"])
            }
        ),
        _ => {
            let value = if let Some(a) = r["cpu_values"].as_array() {
                a.iter()
                    .map(|v| format!("CPU {}=0x{}", v["cpu"], text(&v["hex"])))
                    .collect::<Vec<_>>()
                    .join("  ")
            } else if let Some(v) = r["referenced_object"].as_object() {
                format!(
                    "{} #{}  (0x{})",
                    text(&v["kind"]),
                    v["id"],
                    text(&r["value_hex"])
                )
            } else if let Some(s) = r["value_hex"].as_str() {
                format!("0x{s}")
            } else {
                r["error"].as_str().unwrap_or("").to_owned()
            };
            format!("{}  {}  {value}", text(&r["started_at"]), text(&r["state"]))
        }
    }
}
pub fn lines(v: &Value) -> Vec<String> {
    let mut result = vec![];
    if !v["ready"].is_null() {
        result.push(line(&v["ready"]));
    } else if v.get("key_hex").is_some() {
        result.push(format!(
            "Map #{} {}  ·  key 0x{}",
            v["map"]["id"],
            text(&v["map"]["name"]),
            text(&v["key_hex"])
        ));
    }
    for row in v["samples"]
        .as_array()
        .or(v["intervals"].as_array())
        .into_iter()
        .flatten()
    {
        result.push(line(row));
    }
    if let Some(s) = v["comparison"].as_str() {
        result.push(format!("Comparison  {s}"))
    }
    if v["end"].is_object() {
        result.push(line(&v["end"]))
    } else if v.get("end").is_some() {
        result.push("Incomplete recording · final counts unknown".into())
    }
    if v["summary"].is_object() {
        result.push(line(&v["summary"]))
    }
    result
}
pub fn report(a: &Args, rows: &[Value]) -> Result<(Value, i32)> {
    let first = rows.first().context("Missing key readings.")?;
    let points = first.get("samples").is_some() && first.get("map").is_some();
    let counter = a.route == ["stats", "counter"]
        || (!points
            && first.get("counter").is_some()
            && (a.route == ["report"] || a.route == ["maps", "monitor"] || a.route == ["ui"]));
    if a.get("file").is_some() {
        ensure!(
            ["map_id", "id", "pin", "key_hex", "index", "after", "duration", "interval", "save"]
                .iter()
                .all(|k| a.get(k).is_none()),
            "Use --from with an output format and optional counter declaration only."
        );
    }
    let (ready, samples, end) = if points {
        ensure!(rows.len() == 1, "Unexpected data after point readings.");
        validate::points(first)?;
        let source = first["samples"].as_array().unwrap();
        if a.route == ["diff", "value"] {
            ensure!(source.len() == 2, "Select two reads of the same key.");
        }
        if !counter {
            return Ok((
                first.clone(),
                i32::from(source.iter().any(|v| v["state"] == "unavailable")),
            ));
        }
        let h = json!({"record":"ready","map":first["map"],"key_hex":first["key_hex"],"started_at":source[0]["started_at"]});
        let s = source
            .iter()
            .cloned()
            .enumerate()
            .map(|(n, mut v)| {
                v["sequence"] = json!(n);
                v["missed_intervals"] = json!(0);
                v
            })
            .collect::<Vec<_>>();
        (h, s, Value::Null)
    } else {
        ensure!(
            a.route != ["diff", "value"],
            "Select a saved pair of point readings."
        );
        validate::stream(rows)?;
        (
            first.clone(),
            rows.iter()
                .skip(1)
                .filter(|v| v["record"] == "sample")
                .cloned()
                .collect(),
            rows.last()
                .filter(|v| v["record"] == "end")
                .cloned()
                .unwrap_or(Value::Null),
        )
    };
    if !counter {
        return Ok((
            json!({"ready":ready,"samples":samples,"end":end}),
            status(&end),
        ));
    }
    let field = Field::bind(a, &ready["map"], &ready["counter"])?;
    let mut header = ready;
    header["schema"] = json!(COUNTER);
    header["source"] = json!(if points { "point reads" } else { "key watch" });
    header["counter"] = field.wire.clone();
    let mut intervals = vec![];
    let (mut baseline, mut measured, mut unusable) = (0, 0, 0);
    for (n, r) in samples.iter().enumerate() {
        let mut item = field.interval(n.checked_sub(1).map(|i| &samples[i]), r)?;
        item["record"] = json!("interval");
        match item["state"].as_str() {
            Some("baseline") => baseline += 1,
            Some("measured") => measured += 1,
            _ => unusable += 1,
        }
        intervals.push(item);
    }
    let complete = points || !end.is_null();
    let summary = json!({"record":"summary","measured_intervals":measured,"baseline_reads":baseline,"unusable_reads":unusable,"input_complete":complete,"watch_end":end});
    Ok((
        json!({"schema":COUNTER,"ready":header,"intervals":intervals,"summary":summary}),
        i32::from(!complete || measured == 0 || unusable > 0 || (!points && status(&end) != 0)),
    ))
}
struct Interrupt {
    flag: Arc<AtomicBool>,
    id: signal_hook::SigId,
}
impl Interrupt {
    fn new() -> Result<Self> {
        let flag = Arc::new(AtomicBool::new(false));
        let id = signal_hook::flag::register(signal_hook::consts::SIGINT, flag.clone())?;
        Ok(Self { flag, id })
    }
    fn stopped(&self) -> bool {
        self.flag.load(Ordering::Relaxed)
    }
}
impl Drop for Interrupt {
    fn drop(&mut self) {
        signal_hook::low_level::unregister(self.id);
    }
}
pub fn run(a: &Args) -> Result<i32> {
    let period = a.get("interval").unwrap_or("1").parse()?;
    let duration = a.get("duration").unwrap_or("30").parse()?;
    let (period_ns, span) = validate::schedule(period, duration)?;
    let mut reader = crate::native::Reader::open(
        a.get("map_id").map(str::parse).transpose()?,
        a.get("pin"),
        a.get("key_hex"),
        a.get("index").map(str::parse).transpose()?,
    )?;
    let field = if a.route == ["stats", "counter"] {
        Some(Field::bind(a, &reader.map, &Value::Null)?)
    } else {
        None
    };
    let mut ready = json!({"record":"ready","schema":SCHEMA,"map":reader.map,"key_hex":reader.key_hex,"byte_order":if cfg!(target_endian="little"){"little"}else{"big"},"interval_seconds":period,"duration_seconds":duration,"started_at":now()});
    if array(&reader.map["type"]) {
        let key: [u8; 4] = unhex(&reader.key_hex)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("Invalid array index."))?;
        ready["index"] = json!(u32::from_ne_bytes(key));
    }
    if !reader.possible_cpus.is_empty() {
        ready["possible_cpus"] = json!(reader.possible_cpus);
    }
    if let Some(f) = &field {
        ready["counter"] = f.wire.clone();
    }
    let mut file = a
        .get("save")
        .map(|s| crate::storage::create_recording(Path::new(s)))
        .transpose()?;
    let stop = Interrupt::new()?;
    let mut output_open = true;
    let format = a.get("format").unwrap_or("text");
    let mut emit = |raw: &Value, display: Option<&Value>| -> Result<()> {
        if let Some(w) = file.as_mut() {
            writeln!(w, "{raw}")?;
            w.flush()?;
        }
        if format != "json" && output_open {
            if let Some(view) = display {
                let s = if format == "jsonl" {
                    view.to_string()
                } else {
                    line(view)
                };
                let mut out = std::io::stdout().lock();
                if let Err(e) = writeln!(out, "{s}").and_then(|_| out.flush()) {
                    if e.kind() == std::io::ErrorKind::BrokenPipe && file.is_some() {
                        output_open = false;
                    } else {
                        return Err(e.into());
                    }
                }
            }
        }
        Ok(())
    };
    let mut shown = ready.clone();
    if field.is_some() {
        shown["schema"] = json!(COUNTER);
        shown["source"] = json!("key watch");
    }
    let mut size = 1 + ready.to_string().len();
    ensure!(size <= 1048576, "Key watch header is too large.");
    let mut rows = vec![ready];
    let start = Instant::now();
    emit(&rows[0], Some(&shown))?;
    let (mut next, mut unavailable, mut omitted) = (0, 0, 0);
    let reason = loop {
        let elapsed = start.elapsed().as_nanos() as u64;
        if elapsed >= span {
            break "duration";
        }
        if stop.stopped() {
            break "stopped";
        }
        let due = (next * period_ns).min(span);
        if due > elapsed {
            std::thread::sleep(Duration::from_nanos((due - elapsed).min(25_000_000)));
            continue;
        }
        let mut row = reader.sample()?;
        let slot = elapsed / period_ns;
        row["offset_ns"] = json!(elapsed);
        row["sequence"] = json!(slot);
        row["missed_intervals"] = json!(slot - next);
        row["record"] = json!("sample");
        let bytes = row.to_string().len() + 1;
        if bytes > 1048576 || size + bytes + 512 > 16 * 1048576 {
            omitted = 1;
            break "byte limit";
        }
        size += bytes;
        unavailable += u64::from(row["state"] == "unavailable");
        next = slot + 1;
        let mut interval;
        if let Some(f) = &field {
            interval = f.interval(rows.last().filter(|v| v["record"] == "sample"), &row)?;
            interval["record"] = json!("interval");
            emit(&row, Some(&interval))?
        } else {
            emit(&row, Some(&row))?
        }
        rows.push(row);
    };
    let elapsed = start.elapsed().as_nanos() as u64;
    let count = (rows.len() - 1) as u64;
    let due = span.div_ceil(period_ns).min(elapsed / period_ns + 1);
    let end = json!({"record":"end","reason":reason,"samples":count,"unavailable":unavailable,"omitted":omitted,"missed_intervals":due-count-omitted,"elapsed_ns":elapsed,"finished_at":now()});
    emit(&end, field.is_none().then_some(&end))?;
    rows.push(end);
    let (result, code) = report(a, &rows)?;
    let mut out = std::io::stdout().lock();
    if format == "json" {
        writeln!(out, "{result}")?
    } else if field.is_some() && output_open {
        let s = &result["summary"];
        writeln!(
            out,
            "{}",
            if format == "jsonl" {
                s.to_string()
            } else {
                line(s)
            }
        )?
    }
    Ok(code)
}

#[cfg(test)]
mod tests;
