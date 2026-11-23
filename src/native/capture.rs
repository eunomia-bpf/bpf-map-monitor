use super::{kernel, now, scope};
use anyhow::{anyhow, ensure, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::{
            fs::PermissionsExt,
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const LIMIT: usize = 1024 * 1024;
fn errno(e: &anyhow::Error) -> Option<i32> {
    e.chain().find_map(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .and_then(io::Error::raw_os_error)
    })
}
fn error(e: &anyhow::Error) -> Value {
    json!({"errno":errno(e),"message":format!("{e:#}").chars().map(|c|if c.is_control(){'?'}else{c}).take(256).collect::<String>()})
}
fn enumerate(role: &str) -> Value {
    collect_rows(
        role,
        |cursor| kernel::next(role, cursor),
        |id, budget| {
            if role == "maps" {
                kernel::Map::open(Some(id), None).map(|m| (m.metadata(), None))
            } else {
                kernel::program(id, budget)
            }
        },
        Instant::now() + Duration::from_secs(3),
        4096,
        LIMIT - 1024,
    )
}

fn collect_rows(
    role: &str,
    mut next: impl FnMut(u32) -> io::Result<u32>,
    mut inspect: impl FnMut(u32, usize) -> Result<(Value, Option<anyhow::Error>)>,
    deadline: Instant,
    max_objects: usize,
    max_bytes: usize,
) -> Value {
    let mut rows = Vec::new();
    let mut cursor = 0;
    let mut size = 0;
    let mut budget = 32768;
    let mut issue = Value::Null;
    let stop = loop {
        if Instant::now() >= deadline {
            break "time_limit";
        }
        let id = match next(cursor) {
            Ok(n) if n > cursor => n,
            Ok(_) => {
                issue = error(&anyhow!("Enumerated object IDs did not advance."));
                break "error";
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => break "end",
            Err(e) => {
                issue = error(&e.into());
                break "error";
            }
        };
        if rows.len() == max_objects {
            break "object_limit";
        }
        cursor = id;
        let row = match inspect(id, budget) {
            Ok((m, refs_error)) => {
                let refs = m["map_ids"].as_array();
                budget -= refs.map_or(0, Vec::len);
                let mut row = json!({"id":id,"state":"read","metadata":m});
                if let Some(e) = refs_error {
                    row["refs_error"] = error(&e);
                }
                row
            }
            Err(e) => {
                json!({"id":id,"state":if errno(&e)==Some(libc::ENOENT){"vanished"}else{"unreadable"},"error":error(&e)})
            }
        };
        size += row.to_string().len() + 1;
        if size > max_bytes {
            break "byte_limit";
        }
        rows.push(row);
    };
    json!({"role":role,"stop":stop,"error":issue,"rows":rows})
}

fn native_record(method: Value, read: impl FnOnce() -> Result<Value>) -> Value {
    let started = now();
    let (code, out, err) = match read() {
        Ok(v) => (0, v.to_string().into_bytes(), Vec::new()),
        Err(e) => (1, Vec::new(), format!("{e:#}").into_bytes()),
    };
    let complete_out = out.len() <= LIMIT;
    let complete_err = err.len() <= LIMIT;
    let failure = if !complete_out || !complete_err {
        Some("stream_limit")
    } else if code != 0 {
        Some("nonzero_exit")
    } else {
        None
    };
    json!({"method":method,"started_at":started,"finished_at":now(),"exit_code":code,
        "failure":failure,"error":null,
        "stdout_complete":complete_out,"stderr_complete":complete_err,
        "stdout_b64":STANDARD.encode(&out[..out.len().min(LIMIT)]),"stderr_b64":STANDARD.encode(&err[..err.len().min(LIMIT)])})
}

// Drain both pipes without ever waiting for the child to close the other one.
// A noisy or stalled bpftool produces a replayable truncated/failed record.
fn tool_record(role: &str) -> Value {
    let kind = if role == "maps" { "map" } else { "prog" };
    let argv = ["bpftool", "-j", "-n", kind, "show"];
    let start = Instant::now();
    let started = now();
    let mut v = json!({"argv":argv,"started_at":started,"exit_code":null,"failure":null,"error":null,"stdout_complete":false,"stderr_complete":false,"stdout_b64":"","stderr_b64":""});
    match Command::new("bpftool")
        .args(&argv[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
    {
        Ok(mut child) => {
            let mut streams: [Box<dyn ReadFd>; 2] = [
                Box::new(child.stdout.take().unwrap()),
                Box::new(child.stderr.take().unwrap()),
            ];
            let mut bytes = [Vec::new(), Vec::new()];
            let mut eof = [false, false];
            let drain = (|| -> io::Result<Option<&str>> {
                for s in &streams {
                    let fd = s.as_raw_fd();
                    let old = unsafe { libc::fcntl(fd, libc::F_GETFL) };
                    if old < 0
                        || unsafe { libc::fcntl(fd, libc::F_SETFL, old | libc::O_NONBLOCK) } < 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                }
                let mut block = [0; 8192];
                loop {
                    if start.elapsed() >= Duration::from_secs(10) {
                        return Ok(Some("command_deadline"));
                    }
                    let mut progress = false;
                    for (i, s) in streams.iter_mut().enumerate() {
                        if eof[i] {
                            continue;
                        }
                        match s.read(&mut block) {
                            Ok(0) => {
                                eof[i] = true;
                                progress = true;
                            }
                            Ok(n) => {
                                progress = true;
                                let space = LIMIT - bytes[i].len();
                                bytes[i].extend_from_slice(&block[..space.min(n)]);
                                if n > space {
                                    return Ok(Some("stream_limit"));
                                }
                            }
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                                ) => {}
                            Err(e) => return Err(e),
                        }
                    }
                    if eof == [true, true] && child.try_wait()?.is_some() {
                        return Ok(None);
                    }
                    if !progress {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
            })();
            match drain {
                Ok(Some(reason)) => v["failure"] = json!(reason),
                Err(e) => {
                    v["failure"] = json!("process_cleanup_error");
                    v["error"] = json!(e.to_string());
                }
                Ok(None) => (),
            }
            if !v["failure"].is_null() {
                unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
            }
            match child.wait() {
                Ok(status) => {
                    v["exit_code"] = json!(status.code().or_else(|| status.signal().map(|n| -n)));
                    if !status.success() && v["failure"].is_null() {
                        v["failure"] = json!("nonzero_exit");
                    }
                }
                Err(e) => {
                    v["failure"] = json!("process_cleanup_error");
                    v["error"] = json!(e.to_string());
                }
            }
            for (i, role) in ["stdout", "stderr"].iter().enumerate() {
                v[format!("{role}_b64")] = json!(STANDARD.encode(&bytes[i]));
                v[format!("{role}_complete")] = json!(eof[i]);
            }
        }
        Err(e) => {
            v["failure"] = json!("launch_error");
            v["error"] = json!(e.to_string());
        }
    }
    v["finished_at"] = json!(now());
    v
}
trait ReadFd: Read + AsRawFd {}
impl<T: Read + AsRawFd> ReadFd for T {}

fn batch_refs(programs: &[Value]) -> Value {
    let mut sorted = programs.to_vec();
    if sorted.len() > 4096 {
        sorted.sort_by_key(|p| p.get("map_ids").is_some());
    }
    let mut remaining = 32768;
    let started = Instant::now();
    let mut result = Vec::new();
    for p in sorted.iter().take(4096) {
        let Some(id) = p["id"].as_u64().and_then(|u| u.try_into().ok()) else {
            continue;
        };
        let obj = if started.elapsed() < Duration::from_secs(3) {
            kernel::program(id, remaining).and_then(|(v, e)| match e {
                Some(e) => Err(e),
                None => Ok(v),
            })
        } else {
            Err(anyhow!("Program reference time limit reached."))
        };
        result.push(match obj {
            Ok(v) if v["tag"].is_string() && v["map_ids"].is_array() => {
                remaining -= v["map_ids"].as_array().unwrap().len();
                json!({"id":id,"tag":v["tag"],"map_ids":v["map_ids"]})
            }
            other => {
                let e = other
                    .err()
                    .unwrap_or_else(|| anyhow!("Program reference list unavailable."));
                let err = error(&e);
                json!({"id":id,"error":err["message"],"errno":err["errno"]})
            }
        });
    }
    json!(result)
}

pub fn capture(pin: Option<&str>, backend: Option<&str>, pin_dir: Option<&str>) -> Result<Value> {
    if let Some(p) = pin {
        ensure!(
            Path::new(p).is_absolute() && !p.chars().any(char::is_control) && p.len() <= 1024,
            "pin must be a printable absolute Linux path of at most 1024 bytes"
        );
    }
    let tool = match backend {
        Some("bpftool") => true,
        None | Some("native") => false,
        Some("auto") => std::env::var_os("PATH").is_some_and(|path| {
            std::env::split_paths(&path).any(|dir| {
                fs::metadata(dir.join("bpftool"))
                    .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            })
        }),
        Some(_) => anyhow::bail!("Choose auto, bpftool or native inventory."),
    };
    let version = if let Some(path) = pin_dir {
        ensure!(
            crate::records::valid_pin_path(path),
            "--pin-dir requires a normalized, printable absolute path shorter than 4096 bytes"
        );
        6
    } else {
        5
    };
    let mut body = json!({"schema":format!("bpf-map-monitor/map-observation/v{version}"),"pin_path":pin,"started_at":now(),"before":scope(),"sources":{}});
    for role in ["maps", "programs"] {
        body["sources"][role] = if tool {
            tool_record(role)
        } else {
            native_record(
                json!({"reader":"libbpf","operation":format!("enumerate-{role}")}),
                || Ok(enumerate(role)),
            )
        };
    }
    if let Some(p) = pin {
        body["sources"]["pin_read"] = native_record(
            json!({"reader":"libbpf","operation":"read-pin","path":p}),
            || Ok(kernel::Map::open(None, Some(p))?.pin_metadata()),
        );
    }
    if tool {
        let p = &body["sources"]["programs"];
        if p["exit_code"] == 0 && p["stdout_complete"] == true && p["failure"].is_null() {
            let rows = p["stdout_b64"]
                .as_str()
                .and_then(|s| STANDARD.decode(s).ok())
                .and_then(|b| serde_json::from_slice::<Vec<Value>>(&b).ok());
            if let Some(rows) = rows.filter(|r| !r.is_empty()) {
                body["sources"]["program_refs"] = native_record(
                    json!({"reader":"libbpf","operation":"program-map-ids"}),
                    || Ok(batch_refs(&rows)),
                );
            }
        }
    }
    if let Some(path) = pin_dir {
        body["sources"]["pin_directory"] = native_record(
            json!({"reader":"libbpf","operation":"scan-pin-directory","path":path}),
            || super::pins::scan(Path::new(path)),
        );
    }
    body["after"] = scope();
    body["finished_at"] = json!(now());
    let id = format!("{:x}", Sha256::digest(serde_json::to_vec(&body)?));
    Ok(json!({"observation":body,"id":id}))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(1)
    }
    #[test]
    fn a_vanishing_or_denied_object_keeps_its_id_and_does_not_hide_later_objects() {
        let next = |n| {
            if n < 3 {
                Ok(n + 1)
            } else {
                Err(io::Error::from_raw_os_error(libc::ENOENT))
            }
        };
        let read = |id, _| match id {
            1 => Err(io::Error::from_raw_os_error(libc::ENOENT).into()),
            2 => Err(io::Error::from_raw_os_error(libc::EPERM).into()),
            _ => Ok((json!({"id":3}), None)),
        };
        let v = collect_rows("maps", next, read, deadline(), 4, 4096);
        assert_eq!(v["stop"], "end");
        assert_eq!(v["rows"][0]["state"], "vanished");
        assert_eq!(v["rows"][1]["state"], "unreadable");
        assert_eq!(v["rows"][2]["metadata"]["id"], 3);
    }
    #[test]
    fn enumeration_errors_and_each_budget_have_distinct_stops() {
        let read = |id, _| Ok((json!({"id":id}), None));
        let next = |n| Ok(n + 1);
        assert_eq!(
            collect_rows("maps", next, read, Instant::now(), 9, 2048)["stop"],
            "time_limit"
        );
        assert_eq!(
            collect_rows("maps", next, read, deadline(), 0, 2048)["stop"],
            "object_limit"
        );
        let byte = collect_rows("maps", next, read, deadline(), 9, 1);
        assert_eq!(byte["stop"], "byte_limit");
        assert_eq!(byte["rows"], json!([]));
        let denied = collect_rows(
            "maps",
            |_| Err(io::Error::from_raw_os_error(libc::EACCES)),
            read,
            deadline(),
            9,
            2048,
        );
        assert_eq!(denied["stop"], "error");
        assert_eq!(denied["error"]["errno"], libc::EACCES);
        assert_eq!(
            collect_rows("maps", Ok, read, deadline(), 9, 2048)["stop"],
            "error"
        );
    }
    #[test]
    fn oversized_native_stream_retains_a_bounded_prefix_and_a_receipt() {
        let r = native_record(
            json!({"reader":"libbpf","operation":"program-map-ids"}),
            || Ok(json!("x".repeat(LIMIT))),
        );
        assert_eq!(r["failure"], "stream_limit");
        assert_eq!(r["stdout_complete"], false);
        assert_eq!(
            STANDARD
                .decode(r["stdout_b64"].as_str().unwrap())
                .unwrap()
                .len(),
            LIMIT
        );
    }
}
