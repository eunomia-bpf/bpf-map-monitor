use super::{linux::*, stream::Stream};
use anyhow::{ensure, Result};
use libbpf_sys as b;
use serde_json::{json, Value};
use std::{
    fs::File,
    io::Read,
    mem::size_of,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    thread,
    time::Duration,
};

const HASH: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/hash_members.bpf.o"));
const RING: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ring_backlog.bpf.o"));
const DROPS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/cpumap_drops.bpf.o"));
const ARM_LEAD: u64 = 25_000_000;
enum Sampler {
    Hash {
        _object: Object,
        link: i32,
        id: u32,
        capacity: u32,
    },
    Ring {
        _object: Object,
        program: i32,
        capacity: u32,
    },
    Drops {
        object: Object,
        id: u32,
        cpus: usize,
    },
}
impl Sampler {
    fn new(topic: &str, fd: &OwnedFd, i: &b::bpf_map_info) -> Result<Self> {
        match (topic, i.type_) {
            ("occupancy", 1 | 5 | 9 | 10) => {
                let mut obj = Object::open(HASH)?;
                obj.load()?;
                obj.write("selection", &0u32.to_ne_bytes(), &i.id.to_ne_bytes())?;
                let link = obj.iterator("hash_members")?;
                Ok(Self::Hash {
                    _object: obj,
                    link,
                    id: i.id,
                    capacity: i.max_entries,
                })
            }
            ("occupancy", 27) => {
                let obj = Object::open(RING)?;
                obj.reuse("target_ring", fd.as_raw_fd(), i.max_entries)?;
                obj.load()?;
                let program = obj.program_fd("ring_backlog")?;
                let mut id = 0u32;
                let mut info = b::bpf_prog_info {
                    nr_map_ids: 1,
                    map_ids: (&mut id as *mut u32) as u64,
                    ..Default::default()
                };
                let mut len = size_of::<b::bpf_prog_info>() as u32;
                check(
                    unsafe {
                        b::bpf_obj_get_info_by_fd(
                            program,
                            (&mut info as *mut b::bpf_prog_info).cast(),
                            &mut len,
                        )
                    },
                    "verify ring sampler target",
                )?;
                ensure!(
                    info.nr_map_ids == 1 && id == i.id,
                    "ring sampler bound to unexpected map"
                );
                Ok(Self::Ring {
                    _object: obj,
                    program,
                    capacity: i.max_entries,
                })
            }
            ("drops", 16) => {
                let mut obj = Object::open(DROPS)?;
                obj.load()?;
                obj.attach(&["count_drops"])?;
                let cpus = check(
                    unsafe { b::libbpf_num_possible_cpus() },
                    "count possible CPUs",
                )?;
                ensure!(
                    (1..=65536).contains(&cpus),
                    "unsupported number of possible CPUs"
                );
                Ok(Self::Drops {
                    object: obj,
                    id: i.id,
                    cpus: cpus as usize,
                })
            }
            ("drops", _) => anyhow::bail!("Kernel enqueue drops require a CPU map."),
            _ => anyhow::bail!("Occupancy supports hash maps and kernel ring buffers."),
        }
    }
    fn metric(&self) -> &'static str {
        match self {
            Self::Hash { .. } => "hash-members",
            Self::Ring { .. } => "ring-backlog",
            Self::Drops { .. } => "cpumap-drops",
        }
    }
    fn read(&self) -> Result<u64> {
        match self {
            Self::Hash {
                link, id, capacity, ..
            } => {
                let fd = check(
                    unsafe { b::bpf_iter_create(*link) },
                    "open hash occupancy iteration",
                )?;
                let mut bytes = Vec::new();
                unsafe { File::from_raw_fd(fd) }
                    .take(17)
                    .read_to_end(&mut bytes)?;
                ensure!(
                    bytes.len() == 16 && u32_at(&bytes, 0) == *id && u32_at(&bytes, 4) == 1,
                    "Iterator supplied no unique maintained count for this map."
                );
                let n = u64_at(&bytes, 8);
                ensure!(
                    n <= u64::from(*capacity),
                    "Concurrent counter read outside map capacity."
                );
                Ok(n)
            }
            Self::Ring {
                program, capacity, ..
            } => {
                let v = test_run(*program)?;
                ensure!(
                    v <= *capacity,
                    "Concurrent ring positions outside capacity."
                );
                Ok(u64::from(v))
            }
            Self::Drops { object, cpus, .. } => {
                let values = object.read("selected_counts", &0u32.to_ne_bytes(), 8 * cpus)?;
                values.chunks_exact(8).try_fold(0u64, |sum, v| {
                    sum.checked_add(u64_at(v, 0))
                        .ok_or_else(|| anyhow::anyhow!("enqueue counts overflowed u64"))
                })
            }
        }
    }
    fn arm(&self, start: u64, deadline: u64, expected: u64) -> Result<()> {
        if let Self::Drops { object, id, .. } = self {
            let mut v = [start.to_ne_bytes(), deadline.to_ne_bytes()].concat();
            v.extend(id.to_ne_bytes());
            v.extend([0; 4]);
            object.write("active_window", &0u32.to_ne_bytes(), &v)?;
            ensure!(
                mono() < expected,
                "The enqueue observer missed its clock boundary."
            );
        }
        Ok(())
    }
}
fn wait(t: u64) {
    let now = mono();
    if t > now {
        thread::sleep(Duration::from_nanos(t - now));
    }
}
fn scope(i: &b::bpf_map_info, pin: Option<&str>) -> Result<Value> {
    let h = host()?;
    let m = map_json(i);
    let mut target = json!({"id":i.id,"name":m["name"],"type":m["type"],"key_bytes":i.key_size,"value_bytes":i.value_size,"max_entries":i.max_entries,"node":h["node"],"boot_id":h["boot_id"]});
    if let Some(path) = pin {
        target["pin_path"] = json!(path);
    }
    Ok(target)
}
pub(super) fn record(a: &crate::args::Args, topic: &str) -> Result<i32> {
    let span = window(a)?;
    let period = (seconds(a.get("interval").unwrap_or("1"))? * 1e9).round() as u64;
    ensure!(
        span.div_ceil(period) <= 3600,
        "At most 3600 scheduled reads. Increase the interval or shorten the duration."
    );
    let (fd, i) = target(a)?;
    let mut sampler = Sampler::new(topic, &fd, &i)?;
    let target = scope(&i, a.get("pin"))?;
    let drops = matches!(sampler, Sampler::Drops { .. });
    let start = mono() + if drops { ARM_LEAD } else { 0 };
    let deadline = start + span;
    if drops {
        sampler.arm(start, deadline, start)?;
        wait(start);
    }
    let ready = json!({"record":"ready","schema":"bpf-map-monitor/map-pressure/v1","metric":sampler.metric(),"map":target,"started_at":stamp(),"interval_ns":period,"duration_ns":span,"monotonic_ns":start});
    let mut stream = Stream::begin(a, &ready)?;
    let mut samples = 0usize;
    let mut last = None;
    let mut unavailable = 0;
    let mut reason = "duration";
    let mut cutoff = span;
    loop {
        let mut boundary = None;
        if drops && stream.stopped() {
            let cut = mono() + ARM_LEAD;
            if cut < deadline {
                sampler.arm(start, cut, cut)?;
                wait(cut);
                boundary = Some(cut - start);
                reason = "stopped";
            } else {
                wait(deadline);
            }
        }
        let begin = mono();
        let elapsed = begin - start;
        let final_read = boundary.is_some() || elapsed >= span;
        let slot = if final_read {
            cutoff = boundary.unwrap_or(span);
            if let Sampler::Drops { object, .. } = &mut sampler {
                object.detach();
            }
            cutoff.div_ceil(period)
        } else {
            elapsed / period
        };
        if last != Some(slot) {
            let sample = sampler.read();
            let (value, state, error) = match sample {
                Ok(v) => (Some(v), "read", None),
                Err(e) => {
                    unavailable += 1;
                    (None, "unavailable", Some(e.to_string()))
                }
            };
            let mut row = json!({"record":"sample","sequence":slot,"begin_ns":elapsed,"end_ns":mono()-start,"value":value,"state":state,"error":error});
            if let Some(t) = boundary {
                row["boundary_ns"] = json!(t);
            }
            stream.row(&row)?;
            samples += 1;
            last = Some(slot);
        }
        if final_read {
            break;
        }
        if !drops && stream.stopped() {
            reason = "stopped";
            break;
        }
        let due = deadline.min(start + (slot + 1) * period);
        while mono() < due && !stream.stopped() {
            wait(due.min(mono() + 50_000_000));
        }
    }
    let mut e = json!({"record":"end","reason":reason,"samples":samples,"unavailable":unavailable,"missed":last.unwrap_or(0)+1-samples as u64,"elapsed_ns":mono()-start,"finished_at":stamp()});
    if drops {
        e["cutoff_ns"] = json!(cutoff);
    }
    stream.row(&e)?;
    stream.finish(a)
}
pub(super) fn legacy(a: &crate::args::Args) -> Result<i32> {
    let (fd, i) = target(a)?;
    ensure!(
        matches!(i.type_, 1 | 5 | 9 | 10),
        "Hash membership requires a hash map, including LRU and per-CPU hash maps."
    );
    let count = a.get("samples").unwrap_or("1").parse::<u32>()?;
    ensure!(
        (1..=3600).contains(&count),
        "Choose 1 through 3600 samples."
    );
    let interval = seconds(a.get("interval").unwrap_or("1"))?;
    let period = (interval * 1e9).round() as u64;
    let begin = mono();
    let sampler = Sampler::new("occupancy", &fd, &i)?;
    let start = mono();
    let m = scope(&i, None)?;
    let header = json!({"record":"map","map":m,"source":"kernel element count","unit":"entries","setup_ns":start-begin,"requested_samples":count,"interval_seconds":interval});
    if a.flag("jsonl") {
        println!("{header}")
    } else {
        println!(
            "Map #{}  {}  ·  Kernel element count",
            i.id,
            m["name"].as_str().unwrap_or("")
        );
    }
    let mut due = mono();
    let mut status = 0;
    for idx in 0..count {
        wait(due);
        let read = mono();
        let skip = read.saturating_sub(due) / period;
        due += (skip + 1) * period;
        let mut row = json!({"record":"sample","sequence":idx+1,"started_at":stamp(),"offset_ns":read-start,"missed_intervals":skip});
        match sampler.read() {
            Ok(n) => {
                row["state"] = json!("observed");
                row["entries"] = json!(n);
            }
            Err(e) => {
                status = 1;
                row["state"] = json!("unavailable");
                row["entries"] = Value::Null;
                row["error"] = json!(e.to_string());
            }
        }
        row["finished_at"] = json!(stamp());
        row["read_ns"] = json!(mono() - read);
        if a.flag("jsonl") {
            println!("{row}");
        } else if let Some(n) = row["entries"].as_u64() {
            println!("{}  {n} entries", row["finished_at"].as_str().unwrap());
        } else {
            println!("Unavailable  {}", row["error"]);
        }
    }
    Ok(status)
}
