//! Ownership of Linux tracing objects, links, ring callbacks and map descriptors.
use anyhow::{bail, ensure, Context, Result};
use libbpf_sys as b;
use serde_json::{json, Value};
use std::{
    ffi::{c_void, CStr, CString},
    fs, io,
    mem::size_of,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    ptr::{self, NonNull},
};

pub(super) fn check(code: i32, action: &str) -> Result<i32> {
    if code < 0 {
        Err(io::Error::from_raw_os_error(-code)).context(action.to_owned())
    } else {
        Ok(code)
    }
}
pub(super) fn pointer<T>(p: *mut T, action: &str) -> Result<NonNull<T>> {
    let code = unsafe { b::libbpf_get_error(p.cast()) };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(-code as i32)).context(action.to_owned());
    }
    NonNull::new(p).with_context(|| format!("{action}: {}", io::Error::last_os_error()))
}
pub(super) fn mono() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // CLOCK_MONOTONIC is also the clock used by bpf_ktime_get_ns().
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) },
        0
    );
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}
pub(super) fn tid() -> u32 {
    unsafe { libc::syscall(libc::SYS_gettid) as u32 }
}
pub(super) fn stamp() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, false)
}
pub(super) fn host() -> Result<Value> {
    fn read(path: &str) -> Result<String> {
        Ok(fs::read_to_string(path)?.trim().to_owned())
    }
    Ok(
        json!({"node":read("/proc/sys/kernel/hostname")?,"boot_id":read("/proc/sys/kernel/random/boot_id")?,"machine_id":read("/etc/machine-id")?}),
    )
}
pub(super) fn safe_name(raw: &[u8]) -> String {
    raw.iter()
        .copied()
        .take_while(|c| *c != 0)
        .map(|b| {
            if (32..=126).contains(&b) && b != 92 {
                (b as char).to_string()
            } else {
                format!("\\x{b:02x}")
            }
        })
        .collect()
}
pub(super) fn type_name(n: u32) -> String {
    let p = unsafe { b::libbpf_bpf_map_type_str(n) };
    if p.is_null() {
        format!("type-{n}")
    } else {
        unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
    }
}
pub(super) fn u32_at(bytes: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes(bytes[off..off + 4].try_into().unwrap())
}
pub(super) fn u64_at(bytes: &[u8], off: usize) -> u64 {
    u64::from_ne_bytes(bytes[off..off + 8].try_into().unwrap())
}

pub(super) struct Object {
    obj: NonNull<b::bpf_object>,
    links: Vec<NonNull<b::bpf_link>>,
}
impl Object {
    pub fn open(bytes: &'static [u8]) -> Result<Self> {
        let obj = pointer(
            unsafe {
                b::bpf_object__open_mem(bytes.as_ptr().cast(), bytes.len() as _, ptr::null())
            },
            "open embedded BPF object",
        )?;
        Ok(Self { obj, links: vec![] })
    }
    pub fn program(&self, name: &str) -> Result<NonNull<b::bpf_program>> {
        let name = CString::new(name)?;
        pointer(
            unsafe { b::bpf_object__find_program_by_name(self.obj.as_ptr(), name.as_ptr()) },
            "find BPF program",
        )
    }
    pub fn enable(&self, name: &str, enabled: bool) -> Result<()> {
        check(
            unsafe { b::bpf_program__set_autoload(self.program(name)?.as_ptr(), enabled) },
            "configure BPF program",
        )?;
        Ok(())
    }
    pub fn load(&self) -> Result<()> {
        check(
            unsafe { b::bpf_object__load(self.obj.as_ptr()) },
            "load BPF object (kernel BTF and BPF tracing privileges required)",
        )?;
        Ok(())
    }
    pub fn attach(&mut self, names: &[&str]) -> Result<()> {
        for &name in names {
            self.links.push(pointer(
                unsafe { b::bpf_program__attach(self.program(name)?.as_ptr()) },
                &format!("attach {name}"),
            )?);
        }
        Ok(())
    }
    pub fn detach(&mut self) {
        for link in self.links.drain(..).rev() {
            unsafe {
                b::bpf_link__destroy(link.as_ptr());
            }
        }
    }
    fn map(&self, name: &str) -> Result<NonNull<b::bpf_map>> {
        let name = CString::new(name)?;
        pointer(
            unsafe { b::bpf_object__find_map_by_name(self.obj.as_ptr(), name.as_ptr()) },
            "find BPF collector map",
        )
    }
    pub fn fd(&self, name: &str) -> Result<i32> {
        check(unsafe { b::bpf_map__fd(self.map(name)?.as_ptr()) }, name)
    }
    pub fn read(&self, name: &str, key: &[u8], bytes: usize) -> Result<Vec<u8>> {
        let mut buf = vec![0; bytes];
        check(
            unsafe {
                b::bpf_map__lookup_elem(
                    self.map(name)?.as_ptr(),
                    key.as_ptr().cast(),
                    key.len() as _,
                    buf.as_mut_ptr().cast(),
                    bytes as _,
                    0,
                )
            },
            &format!("read {name}"),
        )?;
        Ok(buf)
    }
    pub fn write(&self, name: &str, key: &[u8], value: &[u8]) -> Result<()> {
        check(
            unsafe {
                b::bpf_map__update_elem(
                    self.map(name)?.as_ptr(),
                    key.as_ptr().cast(),
                    key.len() as _,
                    value.as_ptr().cast(),
                    value.len() as _,
                    0,
                )
            },
            &format!("configure {name}"),
        )?;
        Ok(())
    }
    pub fn count(&self, name: &str, index: u32) -> Result<u64> {
        Ok(u64_at(&self.read(name, &index.to_ne_bytes(), 8)?, 0))
    }
}
impl Drop for Object {
    fn drop(&mut self) {
        self.detach();
        unsafe { b::bpf_object__close(self.obj.as_ptr()) }
    }
}

pub(super) struct Gate {
    name: &'static str,
    current: Vec<u8>,
}
impl Gate {
    pub fn new(name: &'static str) -> Self {
        Self {
            name,
            current: vec![],
        }
    }
    pub fn close(&mut self, obj: &Object) -> Result<()> {
        if !self.current.is_empty() {
            self.current[..8].fill(0);
            obj.write(self.name, &0u32.to_ne_bytes(), &self.current)?;
            self.current.clear();
        }
        Ok(())
    }
    pub fn open(&mut self, obj: &Object, mut setting: Vec<u8>, start: u64) -> Result<()> {
        self.close(obj)?;
        setting[..8].fill(0);
        obj.write(self.name, &0u32.to_ne_bytes(), &setting)?;
        setting[..8].copy_from_slice(&start.to_ne_bytes());
        obj.write(self.name, &0u32.to_ne_bytes(), &setting)?;
        self.current = setting;
        Ok(())
    }
}
struct Queue {
    expected: usize,
    batch: Vec<Vec<u8>>,
    malformed: u64,
}
pub(super) struct Ring {
    ring: NonNull<b::ring_buffer>,
    queue: Box<Queue>,
}
unsafe extern "C" fn receive(ctx: *mut c_void, data: *mut c_void, size: b::size_t) -> i32 {
    let q = unsafe { &mut *ctx.cast::<Queue>() };
    if size as usize == q.expected && !data.is_null() {
        q.batch
            .push(unsafe { std::slice::from_raw_parts(data.cast::<u8>(), q.expected) }.to_vec());
    } else {
        q.malformed = q.malformed.saturating_add(1);
    }
    if q.batch.len() >= 128 {
        -libc::EAGAIN
    } else {
        0
    }
}
impl Ring {
    pub fn new(obj: &Object, map: &str, expected: usize) -> Result<Self> {
        let mut queue = Box::new(Queue {
            expected,
            batch: vec![],
            malformed: 0,
        });
        let ring = pointer(
            unsafe {
                b::ring_buffer__new(
                    obj.fd(map)?,
                    Some(receive),
                    (&mut *queue as *mut Queue).cast(),
                    ptr::null(),
                )
            },
            "open BPF event ring",
        )?;
        Ok(Self { ring, queue })
    }
    pub fn poll(&mut self, ms: i32) -> Result<Vec<Vec<u8>>> {
        let n = unsafe { b::ring_buffer__poll(self.ring.as_ptr(), ms) };
        if n != -libc::EINTR && n != -libc::EAGAIN {
            check(n, "read BPF event ring")?;
        }
        Ok(std::mem::take(&mut self.queue.batch))
    }
    pub fn malformed(&self) -> u64 {
        self.queue.malformed
    }
}
impl Drop for Ring {
    fn drop(&mut self) {
        unsafe { b::ring_buffer__free(self.ring.as_ptr()) }
    }
}
pub(super) fn private_map(
    ty: u32,
    name: &str,
    key: u32,
    value: u32,
    cap: u32,
    inner: Option<i32>,
) -> Result<OwnedFd> {
    let opts = b::bpf_map_create_opts {
        sz: size_of::<b::bpf_map_create_opts>() as _,
        inner_map_fd: inner.unwrap_or_default() as u32,
        ..Default::default()
    };
    let fd = check(
        unsafe { b::bpf_map_create(ty, CString::new(name)?.as_ptr(), key, value, cap, &opts) },
        "create private calibration map",
    )?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}
pub(super) fn info(fd: &OwnedFd) -> Result<b::bpf_map_info> {
    let mut info = b::bpf_map_info::default();
    let mut size = size_of::<b::bpf_map_info>() as u32;
    check(
        unsafe {
            b::bpf_obj_get_info_by_fd(
                fd.as_raw_fd(),
                (&mut info as *mut b::bpf_map_info).cast(),
                &mut size,
            )
        },
        "identify map",
    )?;
    ensure!(size >= 40 && info.id > 0, "incomplete BPF map identity");
    Ok(info)
}
pub(super) fn window(a: &crate::args::Args) -> Result<u64> {
    let secs = seconds(a.get("duration").unwrap_or("30"))?;
    Ok((secs * 1e9).round() as u64)
}
pub(super) fn seconds(s: &str) -> Result<f64> {
    let v = if let Some(x) = s.strip_suffix("ms") {
        x.parse::<f64>()? / 1000.
    } else if let Some(x) = s.strip_suffix('m') {
        x.parse::<f64>()? * 60.
    } else if let Some(x) = s.strip_suffix('h') {
        x.parse::<f64>()? * 3600.
    } else {
        s.trim_end_matches('s').parse()?
    };
    if !(0.1..=3600.).contains(&v) {
        bail!("Choose a time from 100ms to 1h.");
    }
    Ok(v)
}

pub(super) fn target(a: &crate::args::Args) -> Result<(OwnedFd, b::bpf_map_info)> {
    let id = a
        .get("map_id")
        .or_else(|| a.get("id"))
        .map(str::parse)
        .transpose()?;
    let (fd, _) = crate::native::open_map(id, a.get("pin"))?;
    let map = info(&fd)?;
    Ok((fd, map))
}
pub(super) fn map_json(i: &b::bpf_map_info) -> Value {
    let name = i.name.map(|n| n as u8);
    json!({"id":i.id,"type":type_name(i.type_),"name":safe_name(&name),"key_size":i.key_size,"value_size":i.value_size,"max_entries":i.max_entries})
}
pub(super) use crate::native::hex;
pub(super) fn finish_at(wall: &str, start: u64, end: u64) -> Result<String> {
    let t = chrono::DateTime::parse_from_rfc3339(wall)?;
    Ok(
        (t + chrono::TimeDelta::microseconds((end.saturating_sub(start) / 1000) as i64))
            .to_rfc3339_opts(chrono::SecondsFormat::Micros, false),
    )
}
pub(super) fn map_metrics<const N: usize>(obj: &Object, name: &str) -> Result<[u64; N]> {
    let mut counts = [0; N];
    for (idx, c) in counts.iter_mut().enumerate() {
        *c = obj.count(name, idx as u32)?;
    }
    Ok(counts)
}
impl Object {
    pub fn counts(
        &self,
        name: &str,
        key_bytes: usize,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, u64)>> {
        let map = self.map(name)?;
        let mut rows = vec![];
        let mut prev: Option<Vec<u8>> = None;
        for _ in 0..=limit {
            let mut next = vec![0; key_bytes];
            let r = unsafe {
                b::bpf_map__get_next_key(
                    map.as_ptr(),
                    prev.as_ref().map_or(ptr::null(), |p| p.as_ptr().cast()),
                    next.as_mut_ptr().cast(),
                    key_bytes as _,
                )
            };
            if r == -libc::ENOENT {
                return Ok(rows);
            }
            check(r, "enumerate counters")?;
            let count = u64_at(&self.read(name, &next, 8)?, 0);
            prev = Some(next.clone());
            rows.push((next, count));
        }
        bail!("Kernel counter count exceeds its declared capacity.")
    }
}
pub(super) struct Bins {
    width: u64,
    intervals: u32,
}
impl Bins {
    pub fn from_args(a: &crate::args::Args, span: u64) -> Result<Option<Self>> {
        let Some(width) = a.get("bucket") else {
            return Ok(None);
        };
        let width = (seconds(width)? * 1e9).round() as u64;
        let count = span.div_ceil(width);
        ensure!(
            count <= 512,
            "Choose a wider bucket or shorter window (at most 512 intervals)."
        );
        Ok(Some(Self {
            width,
            intervals: count as u32,
        }))
    }
    pub fn configure(&self, obj: &Object) -> Result<()> {
        let mut v = self.width.to_ne_bytes().to_vec();
        v.extend(self.intervals.to_ne_bytes());
        v.extend([0; 4]);
        obj.write("intervals", &0u32.to_ne_bytes(), &v)
    }
    pub fn header(&self) -> Value {
        json!({"width_ns":self.width,"intervals":self.intervals,"cell_limit":4096,"basis":"monotonic return time"})
    }
    pub fn read(
        &self,
        obj: &Object,
        start: u64,
        end: u64,
        decode: fn(u32, i32, u64) -> Result<Value>,
    ) -> Result<Value> {
        let mut bins = Vec::new();
        for i in 0..(end - start).div_ceil(self.width) {
            let t = start + i * self.width;
            bins.push(json!({"start_ns":t,"end_ns":end.min(t+self.width),"counts":[],"unclassified":obj.count("time_misses",i as u32)?}));
        }
        for (key, n) in obj.counts("time_counts", 12, 4096)? {
            let bin = bins
                .get_mut(u32_at(&key, 0) as usize)
                .context("counter outside interval")?;
            bin["counts"].as_array_mut().unwrap().push(decode(
                u32_at(&key, 4),
                u32_at(&key, 8) as i32,
                n,
            )?);
        }
        for bin in &mut bins {
            sort_counts(bin["counts"].as_array_mut().unwrap());
        }
        Ok(json!(bins))
    }
}
pub(super) fn sort_counts(v: &mut [Value]) {
    v.sort_by(|a, b| {
        a["operation"]
            .as_str()
            .cmp(&b["operation"].as_str())
            .then(a["outcome"].as_str().cmp(&b["outcome"].as_str()))
            .then(a["result"].as_i64().cmp(&b["result"].as_i64()))
    });
}
pub(super) fn test_run(fd: i32) -> Result<u32> {
    let packet = [0u8; 64];
    let mut opts = b::bpf_test_run_opts {
        sz: size_of::<b::bpf_test_run_opts>() as _,
        data_in: packet.as_ptr().cast(),
        data_size_in: packet.len() as _,
        repeat: 1,
        ..Default::default()
    };
    check(
        unsafe { b::bpf_prog_test_run_opts(fd, &mut opts) },
        "execute private BPF test run",
    )?;
    Ok(opts.retval)
}
impl Object {
    pub fn program_fd(&self, name: &str) -> Result<i32> {
        check(
            unsafe { b::bpf_program__fd(self.program(name)?.as_ptr()) },
            name,
        )
    }
    pub fn iterator(&mut self, name: &str) -> Result<i32> {
        let link = pointer(
            unsafe { b::bpf_program__attach_iter(self.program(name)?.as_ptr(), ptr::null()) },
            "attach map iterator",
        )?;
        self.links.push(link);
        check(
            unsafe { b::bpf_link__fd(link.as_ptr()) },
            "open BPF iterator link",
        )
    }
    pub fn reuse(&self, name: &str, fd: i32, capacity: u32) -> Result<()> {
        let map = self.map(name)?.as_ptr();
        check(
            unsafe { b::bpf_map__set_max_entries(map, capacity) },
            "configure selected ring capacity",
        )?;
        check(
            unsafe { b::bpf_map__reuse_fd(map, fd) },
            "bind selected read-only ring",
        )?;
        Ok(())
    }
}
