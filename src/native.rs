//! Live map inventory, direct relationships and bounded point observations.
#[cfg(target_os = "linux")]
mod capture;
mod detail;
#[cfg(target_os = "linux")]
mod holders;
#[cfg(target_os = "linux")]
mod kernel;
#[cfg(target_os = "linux")]
mod pins;
mod reader;
use crate::args::Args;
pub use crate::storage::save_json;
use anyhow::{bail, ensure, Context, Result};
#[cfg(target_os = "linux")]
pub use capture::capture;
pub use reader::Reader;
use serde_json::{json, Value};
use std::{
    io::{self, Write},
    path::Path,
    time::Duration,
};

#[cfg(not(target_os = "linux"))]
fn requires_linux<T>() -> Result<T> {
    bail!("Live map observation requires Linux. Open a saved recording to inspect its captured state.")
}
#[cfg(not(target_os = "linux"))]
pub fn capture(_: Option<&str>, _: Option<&str>, _: Option<&str>) -> Result<Value> {
    requires_linux()
}
#[cfg(target_os = "linux")]
pub fn open_map(id: Option<u32>, pin: Option<&str>) -> Result<(std::os::fd::OwnedFd, Value)> {
    let object = kernel::Map::open(id, pin)?;
    let metadata = object.metadata();
    Ok((object.fd, metadata))
}
#[cfg(target_os = "linux")]
fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}
#[cfg(target_os = "linux")]
fn scope() -> Value {
    let read = |p: &str| {
        std::fs::read_to_string(p)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    json!({"node":read("/proc/sys/kernel/hostname"),"machine_id":read("/etc/machine-id"),"boot_id":read("/proc/sys/kernel/random/boot_id"),
        "mount_namespace":std::fs::read_link("/proc/self/ns/mnt").ok().and_then(|p|p.into_os_string().into_string().ok())})
}
#[cfg(target_os = "linux")]
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(2 * bytes.len());
    for &b in bytes {
        s.push(char::from(DIGITS[(b >> 4) as usize]));
        s.push(char::from(DIGITS[(b & 15) as usize]));
    }
    s
}
fn number(a: &Args, key: &str) -> Result<Option<u32>> {
    Ok(a.get(key).map(str::parse).transpose()?)
}
fn display(v: &Value) -> String {
    let s = v.as_str().map(str::to_owned).unwrap_or_else(|| {
        if v.is_null() {
            "unknown".into()
        } else {
            v.to_string()
        }
    });
    s.chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}
fn comparison(a: &Value, b: &Value) -> (&'static str, Option<Vec<Value>>) {
    let (first, last) = (&a["state"], &b["state"]);
    if first == "unavailable" || last == "unavailable" {
        return ("unknown", None);
    }
    if first != last {
        return (
            if last == "absent" {
                "disappeared"
            } else {
                "appeared"
            },
            None,
        );
    }
    if first == "absent" {
        return ("absent at both reads", None);
    }
    if a.get("referenced_object").is_some() || b.get("referenced_object").is_some() {
        if a["referenced_object"].is_null() || b["referenced_object"].is_null() {
            return ("unknown", None);
        }
        return (
            if a["referenced_object"] == b["referenced_object"] {
                "same object ID"
            } else {
                "different object IDs"
            },
            None,
        );
    }
    if let (Some(lhs), Some(rhs)) = (a["cpu_values"].as_array(), b["cpu_values"].as_array()) {
        if lhs.len() != rhs.len() || lhs.iter().zip(rhs).any(|(x, y)| x["cpu"] != y["cpu"]) {
            return ("unknown", None);
        }
        let changed = lhs
            .iter()
            .zip(rhs)
            .filter(|(x, y)| x["hex"] != y["hex"])
            .map(|(x, _)| x["cpu"].clone())
            .collect::<Vec<_>>();
        return (
            if changed.is_empty() {
                "equal bytes"
            } else {
                "different bytes"
            },
            Some(changed),
        );
    }
    (
        if a["value_hex"] == b["value_hex"] {
            "equal bytes"
        } else {
            "different bytes"
        },
        None,
    )
}
pub fn read_value(a: &Args) -> Result<Value> {
    let mut reader = Reader::open(
        number(a, "id")?,
        a.get("pin"),
        a.get("key_hex"),
        number(a, "index")?,
    )?;
    let mut samples = vec![reader.sample()?];
    let after = a
        .get("after")
        .map(str::parse::<f64>)
        .transpose()?
        .or_else(|| (a.route == ["diff", "value"]).then_some(1.0));
    if let Some(seconds) = after {
        ensure!(
            seconds > 0.0 && seconds <= 60.0,
            "The second read must be more than 0 and at most 60 seconds later."
        );
        std::thread::sleep(Duration::from_secs_f64(seconds));
        samples.push(reader.sample()?);
    }
    let mut v = json!({"map":reader.map,"key_hex":reader.key_hex,"samples":samples});
    if samples.len() == 2 {
        let (state, cpus) = comparison(&samples[0], &samples[1]);
        v["comparison"] = json!(state);
        if let Some(cpus) = cpus {
            v["changed_cpus"] = json!(cpus);
        }
    }
    Ok(v)
}
#[cfg(target_os = "linux")]
fn access(id: Option<u32>, pin: Option<&str>) -> Result<Value> {
    let start = now();
    let object = kernel::Map::open(id, pin)?;
    let m = object.pin_metadata();
    let scope = scope();
    let flags = m["flags"].as_u64();
    let program = match flags.map(|n| n & 384) {
        Some(0) => "no-program-access-flag",
        Some(128) => "read-only",
        Some(256) => "write-only",
        Some(_) => "conflicting",
        None => "unknown",
    };
    let freeze = match m["frozen"].as_u64() {
        Some(0) => "not-frozen",
        Some(1) => "frozen",
        _ => "unknown",
    };
    Ok(
        json!({"schema":"bpf-map-monitor/map-access/v1","map":m,"boot_id":scope["boot_id"],"node":scope["node"],"started_at":start,"finished_at":now(),
        "source":"Linux map info and /proc/self/fdinfo on the same read-only map descriptor",
        "policy":{"map_flags":flags,"program_value_access":program,"userspace_freeze":freeze,"freeze_source":"fdinfo"}}),
    )
}

#[cfg(target_os = "linux")]
fn pin_binding(pin: &str, id: Option<u32>) -> Result<Value> {
    ensure!(
        Path::new(pin).is_absolute(),
        "Enter an absolute bpffs pin path."
    );
    let before = scope();
    let started = now();
    let (map, source, boot) = match access(None, Some(pin)) {
        Ok(v) => (
            v["map"].clone(),
            json!({"status":"ok","method":"read-only map FD"}),
            v["boot_id"].clone(),
        ),
        Err(e) => (
            Value::Null,
            json!({"status":"unavailable","reason":format!("{e:#}")}),
            Value::Null,
        ),
    };
    let after = scope();
    let verified = before == after
        && before["boot_id"].is_string()
        && before["mount_namespace"].is_string()
        && (map.is_null() || boot == before["boot_id"]);
    let mut window = json!({"started_at":started,"finished_at":now()});
    for f in ["node", "boot_id", "mount_namespace"] {
        window[f] = if before[f] == after[f] {
            before[f].clone()
        } else {
            Value::Null
        };
    }
    let binding = if map.is_null() {
        "unknown"
    } else if id.is_some_and(|n| map["id"] != n) {
        "different-id"
    } else {
        "observed"
    };
    Ok(
        json!({"relation":"pin","path":pin,"expected_map_id":id,"map":map,"binding":binding,"scope_verified":verified,"window":window,"source":source}),
    )
}

#[cfg(target_os = "linux")]
fn relations(a: &Args) -> Result<i32> {
    let pid = number(a, "pid")?;
    let map = number(a, "map")?;
    if a.route == ["maps", "holders"] {
        ensure!(
            pid.is_some() || map.is_some() || a.flag("all"),
            "Choose --pid PID, --map ID, --all, or --from FILE."
        );
    } else if pid.is_some() {
        ensure!(
            map.is_none() && a.get("pin").is_none() && a.get("kind") != Some("program"),
            "Use --pid PID to find that process’s map FDs."
        );
    } else if let Some(pin) = a.get("pin") {
        ensure!(
            a.get("kind").is_none() && a.get("backend").is_none(),
            "Use --pin with an absolute path and optionally --map ID."
        );
        let v = pin_binding(pin, map)?;
        print(a, &v)?;
        return Ok(i32::from(
            v["binding"] != "observed" || v["scope_verified"] != true,
        ));
    } else if a.get("kind") != Some("process") {
        let id = map.context("Choose --map ID, --pid PID or --pin PATH.")?;
        return crate::records::program_relations(a, &capture(None, a.get("backend"), None)?, id);
    } else {
        ensure!(map.is_some(), "Choose --map ID for process relationships.");
    }
    ensure!(
        a.get("backend").is_none(),
        "--backend selects a live inventory source for program references."
    );
    let scan = holders::scan_holders(pid, map);
    if let Some(path) = a.get("out") {
        save_json(Path::new(path), &scan)?;
    }
    print(a, &scan)?;
    Ok(i32::from(scan["status"] != "ok"))
}

fn print(a: &Args, v: &Value) -> Result<()> {
    let mut out = io::stdout().lock();
    match a.get("format").unwrap_or("text") {
        "jsonl" => {
            serde_json::to_writer(&mut out, v)?;
            writeln!(out)?;
        }
        "json" => {
            serde_json::to_writer_pretty(&mut out, v)?;
            writeln!(out)?;
        }
        _ if a.flag("json") || a.flag("as_json") => {
            serde_json::to_writer_pretty(&mut out, v)?;
            writeln!(out)?;
        }
        _ => {
            for line in detail_lines(v).context("Missing detail view")? {
                writeln!(out, "{line}")?;
            }
        }
    }
    Ok(())
}

pub use detail::detail_lines;

pub fn run(a: &Args) -> Result<i32> {
    let route = a.route.last().context("missing live action")?.as_str();
    match route {
        "list" | "monitor" | "capture" => {
            let envelope = capture(a.get("pin"), a.get("backend"), a.get("pin_dir"))?;
            if let Some(path) = a.get("save").or_else(|| a.get("out")) {
                save_json(Path::new(path), &envelope)?;
            }
            if route == "capture" {
                let (view, usable) = crate::records::capture_summary(&envelope)?;
                let mut out = io::stdout().lock();
                let counts = ["maps", "programs"].map(|role| {
                    if view["sources"][role]["status"] == "ok" {
                        format!("{} {role}", view[role].as_array().map_or(0, Vec::len))
                    } else {
                        format!("{role} unknown")
                    }
                });
                let path = a.get("out").context("missing capture destination")?;
                writeln!(
                    out,
                    "Saved observation to {} ({}).",
                    display(&json!(path)),
                    counts.join(", ")
                )?;
                writeln!(out, "Observation ID  {}", display(&envelope["id"]))?;
                for issue in view["issues"].as_array().into_iter().flatten() {
                    writeln!(out, "Gap  {}", display(issue))?;
                }
                Ok(i32::from(!usable))
            } else {
                crate::records::render_inventory(a, &envelope)
            }
        }
        "sample-key" | "read" | "value" => {
            let v = read_value(a)?;
            if let Some(path) = a.get("save") {
                save_json(Path::new(path), &v)?;
            }
            print(a, &v)?;
            Ok(i32::from(
                v["samples"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|s| s["state"] == "unavailable"),
            ))
        }
        #[cfg(target_os = "linux")]
        "access" => {
            let v = access(number(a, "id")?, a.get("pin"))?;
            print(a, &v)?;
            Ok(0)
        }
        #[cfg(target_os = "linux")]
        "keys" | "count-keys" => {
            let v = reader::walk(
                number(a, "id")?,
                a.get("pin"),
                number(a, "max_steps")?.unwrap_or(256) as usize,
                (route == "keys").then_some(number(a, "limit")?.unwrap_or(8) as usize),
            )?;
            print(a, &v)?;
            Ok(i32::from(v["stop"] == "unavailable"))
        }
        #[cfg(target_os = "linux")]
        "holders" | "relations" => relations(a),
        #[cfg(not(target_os = "linux"))]
        _ => requires_linux(),
        #[cfg(target_os = "linux")]
        _ => bail!("Unknown live action {route}."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn comparisons_preserve_absence_and_failed_reads() {
        let a = json!({"state":"absent"});
        let p = json!({"state":"present","value_hex":"00"});
        assert_eq!(comparison(&a, &a).0, "absent at both reads");
        assert_eq!(comparison(&a, &p).0, "appeared");
        assert_eq!(comparison(&p, &a).0, "disappeared");
        assert_eq!(
            comparison(&json!({"state":"unavailable","errno":1}), &p).0,
            "unknown"
        );
    }
}
