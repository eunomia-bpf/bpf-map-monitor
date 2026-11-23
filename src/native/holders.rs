use super::{now, scope};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid procfs record")
}
fn read(path: &Path, limit: u64) -> io::Result<String> {
    let mut b = Vec::new();
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?
        .take(limit + 1)
        .read_to_end(&mut b)?;
    if b.len() as u64 > limit {
        return Err(invalid());
    }
    Ok(String::from_utf8_lossy(&b).into_owned())
}
fn dir(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)
}
fn pid_ns(path: &Path) -> Option<String> {
    let raw = fs::read_link(path)
        .ok()?
        .into_os_string()
        .into_string()
        .ok()?;
    let num = raw.strip_prefix("pid:[")?.strip_suffix(']')?;
    num.parse::<u64>().ok()?;
    Some(raw)
}
fn hidepid(root: &Path) -> Option<&'static str> {
    for file in ["mounts", "mountinfo"] {
        let Ok(contents) = read(&root.join("self").join(file), 1024 * 1024) else {
            continue;
        };
        let mut candidates = contents.lines().filter_map(|line| {
            if file == "mounts" {
                let mut fields = line.split_ascii_whitespace();
                fields.next()?;
                (fields.next()? == "/proc" && fields.next()? == "proc")
                    .then(|| fields.next())
                    .flatten()
                    .map(str::to_owned)
            } else {
                let (mount, kind) = line.split_once(" - ")?;
                let mut m = mount.split_ascii_whitespace();
                let mut k = kind.split_ascii_whitespace();
                if m.nth(4)? != "/proc" || k.next()? != "proc" {
                    return None;
                }
                let mount_flags = m.next()?;
                k.next()?;
                Some(format!("{mount_flags},{}", k.next()?))
            }
        });
        if let Some(options) = candidates.next().filter(|_| candidates.next().is_none()) {
            let policy = match options
                .split(',')
                .find_map(|s| s.strip_prefix("hidepid="))
                .unwrap_or("0")
            {
                "off" | "0" => "0",
                "noaccess" | "1" => "1",
                "invisible" | "2" => "2",
                "ptraceable" | "4" => "4",
                _ => continue,
            };
            return Some(policy);
        }
    }
    None
}
fn process(base: &Path, pid: u32) -> io::Result<Value> {
    let stat = read(&base.join("stat"), 8192)?;
    let (start, tail) = stat.rsplit_once(") ").ok_or_else(invalid)?;
    let comm = start
        .strip_prefix(&format!("{pid} ("))
        .ok_or_else(invalid)?;
    let ticks = tail
        .split_ascii_whitespace()
        .nth(19)
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(invalid)?;
    let comm: String = comm
        .chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect();
    if comm.len() > 256 {
        return Err(invalid());
    }
    Ok(
        json!({"pid":pid,"start_ticks":ticks,"comm":comm,"process_pid_namespace":pid_ns(&base.join("ns/pid"))}),
    )
}
fn fdinfo(text: &str) -> io::Result<(u32, Option<u32>)> {
    let mut id = None;
    let mut ty = None;
    let mut flags = None;
    let mut flags_seen = false;
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let n = v.trim();
        match k {
            "map_id" | "map_type" => {
                let slot = if k == "map_id" { &mut id } else { &mut ty };
                if slot.is_some() {
                    return Err(invalid());
                }
                *slot = Some(
                    n.parse::<u32>()
                        .ok()
                        .filter(|n| *n > 0)
                        .ok_or_else(invalid)?,
                );
            }
            "flags" => {
                flags = if flags_seen {
                    None
                } else {
                    u32::from_str_radix(n, 8).ok()
                };
                flags_seen = true;
            }
            _ => (),
        }
    }
    ty.ok_or_else(invalid)?;
    Ok((id.ok_or_else(invalid)?, flags))
}

#[derive(Default)]
struct Counts {
    seen: u64,
    checked: u64,
    denied: u64,
    vanished: u64,
    unreadable: u64,
}
impl Counts {
    fn gap(&mut self, e: &io::Error) {
        match e.raw_os_error() {
            Some(libc::EACCES | libc::EPERM) => self.denied += 1,
            Some(libc::ENOENT | libc::ESRCH | libc::EBADF) => self.vanished += 1,
            _ => self.unreadable += 1,
        }
    }
    fn gaps(&self) -> u64 {
        self.denied + self.vanished + self.unreadable
    }
}
struct Scan {
    p: Counts,
    f: Counts,
    fdinfo: u64,
    stop: &'static str,
    started: Instant,
    pid: Option<u32>,
    map: Option<u32>,
    rows: Vec<Value>,
    selected: Value,
}
impl Scan {
    fn expired(&mut self) -> bool {
        if self.started.elapsed() >= Duration::from_secs(4) {
            self.stop = "time_limit";
            true
        } else {
            false
        }
    }
    fn scan(&mut self, root: &Path, pid: u32) -> io::Result<()> {
        let dir_handle = dir(&root.join(pid.to_string()))?;
        // Anchor all subsequent lookups to this process directory through PID reuse.
        let base = PathBuf::from(format!("/proc/self/fd/{}", dir_handle.as_raw_fd()));
        let before = process(&base, pid)?;
        if self.pid.is_some() {
            self.selected = before.clone();
        }
        let mut matches = BTreeMap::<u32, BTreeMap<u32, Option<u32>>>::new();
        for entry in fs::read_dir(base.join("fd"))? {
            if self.expired() {
                break;
            }
            if self.f.seen == 65536 {
                self.stop = "fd_limit";
                break;
            }
            let entry = entry?;
            let Some(number) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            self.f.seen += 1;
            let query = (|| -> io::Result<()> {
                let link = fs::read_link(entry.path())?;
                if matches!(
                    link.to_str(),
                    Some("anon_inode:bpf-map" | "anon_inode:[bpf-map]")
                ) {
                    self.fdinfo += 1;
                    let (id, flags) = fdinfo(&read(&base.join(format!("fdinfo/{number}")), 8192)?)?;
                    if self.map.is_none_or(|m| m == id) {
                        matches.entry(id).or_default().insert(number, flags);
                    }
                }
                Ok(())
            })();
            match query {
                Ok(()) => self.f.checked += 1,
                Err(e) => self.f.gap(&e),
            }
        }
        let after = process(&base, pid)?;
        if before["start_ticks"] != after["start_ticks"] {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
        if self.pid.is_some() {
            self.selected = after.clone();
        }
        for (id, fd_flags) in matches {
            let mut row = after.clone();
            row["map_id"] = json!(id);
            row["fds"] = json!(fd_flags.keys().collect::<Vec<_>>());
            row["fd_flags"] = json!(fd_flags);
            self.rows.push(row);
        }
        Ok(())
    }
    fn visit(&mut self, root: &Path, pid: u32) {
        self.p.seen += 1;
        match self.scan(root, pid) {
            Ok(()) => self.p.checked += 1,
            Err(e) => self.p.gap(&e),
        }
    }
}
pub(super) fn scan_holders(pid: Option<u32>, map: Option<u32>) -> Value {
    let root = Path::new("/proc");
    let mut report = scope();
    report["started_at"] = json!(now());
    let mut s = Scan {
        p: Counts::default(),
        f: Counts::default(),
        fdinfo: 0,
        stop: "finished",
        started: Instant::now(),
        pid,
        map,
        rows: Vec::new(),
        selected: Value::Null,
    };
    let policy = hidepid(root);
    if let Some(pid) = pid {
        s.visit(root, pid);
    } else {
        let result = (|| -> io::Result<()> {
            for entry in fs::read_dir(root)? {
                if s.expired() {
                    break;
                }
                let Some(pid) = entry?
                    .file_name()
                    .to_str()
                    .and_then(|n| n.parse::<u32>().ok())
                else {
                    continue;
                };
                if s.p.seen >= 8192 {
                    s.stop = "process_limit";
                    break;
                }
                s.visit(root, pid);
                if s.stop != "finished" {
                    break;
                }
            }
            Ok(())
        })();
        if let Err(e) = result {
            s.p.gap(&e);
            s.stop = "listing_failed";
        }
    }
    s.rows
        .sort_by_key(|r| (r["pid"].as_u64(), r["map_id"].as_u64()));
    let status = if s.p.checked == 0 {
        "unavailable"
    } else if s.stop == "finished"
        && s.p.gaps() == 0
        && s.f.gaps() == 0
        && (pid.is_some() || policy == Some("0"))
    {
        "ok"
    } else {
        "partial"
    };
    let v = json!({"schema":"bpf-map-monitor/map-holders/v1","source":"Linux procfs process-leader fd and fdinfo",
        "pid_namespace":pid_ns(&root.join("1/ns/pid")),"observer_pid_namespace":pid_ns(&root.join("self/ns/pid")),"procfs_hidepid":policy,
        "fdinfo_o_path":libc::O_PATH,"scope":{"pid":pid,"map_id":map},"process":s.selected,"holders":s.rows,"status":status,
        "finished_at":now(),"elapsed_ns":s.started.elapsed().as_nanos() as u64,
        "coverage":{"processes_seen":s.p.seen,"processes_scanned":s.p.checked,"fds_seen":s.f.seen,"fds_checked":s.f.checked,
            "fdinfo_reads":s.fdinfo,"processes_denied":s.p.denied,"processes_vanished":s.p.vanished,"processes_unreadable":s.p.unreadable,
            "fds_denied":s.f.denied,"fds_vanished":s.f.vanished,"fds_unreadable":s.f.unreadable,"stop_reason":s.stop}});
    report
        .as_object_mut()
        .unwrap()
        .extend(v.as_object().unwrap().clone());
    report
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reads_open_mode_not_map_flags() {
        assert_eq!(
            fdinfo("map_id: 2\nmap_type: 1\nmap_flags: 0\nflags: 0100002\n").unwrap(),
            (2, Some(0o100002))
        );
        assert!(fdinfo("map_id: 2\nmap_type: 1\nmap_id: 2\n").is_err());
    }
    #[test]
    fn mountinfo_recovers_hidden_pid_scope_when_mounts_is_unavailable() {
        let root = tempfile::tempdir().unwrap();
        let proc = root.path().join("self");
        fs::create_dir(&proc).unwrap();
        assert_eq!(hidepid(root.path()), None);
        fs::write(
            proc.join("mountinfo"),
            "7 1 0:5 / /proc rw,nosuid - proc proc rw,hidepid=invisible\n",
        )
        .unwrap();
        assert_eq!(hidepid(root.path()), Some("2"));
        fs::write(proc.join("mounts"), "proc /proc proc rw,hidepid=off 0 0\n").unwrap();
        assert_eq!(hidepid(root.path()), Some("0"));
    }
}
