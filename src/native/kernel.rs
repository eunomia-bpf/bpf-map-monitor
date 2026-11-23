//! Read-only access to kernel objects. Every follow-up query uses the held descriptor.
use anyhow::{anyhow, bail, ensure, Context, Result};
use libbpf_sys as bpf;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    ffi::{CStr, CString},
    fs, io,
    io::Read,
    mem::{offset_of, size_of},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    path::Path,
};

pub(super) fn check(status: i32) -> io::Result<i32> {
    if status >= 0 {
        Ok(status)
    } else {
        Err(io::Error::from_raw_os_error(-status))
    }
}

fn fd(result: i32) -> io::Result<OwnedFd> {
    Ok(unsafe { OwnedFd::from_raw_fd(check(result)?) })
}

fn c_name(ptr: *const std::ffi::c_char) -> Option<String> {
    if ptr.is_null() {
        None
    } else {
        Some(
            unsafe { CStr::from_ptr(ptr) }
                .to_string_lossy()
                .into_owned(),
        )
    }
}

fn name(bytes: &[libc::c_char]) -> String {
    let bytes: Vec<_> = bytes
        .iter()
        .copied()
        .take_while(|c| *c != 0)
        .map(|c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

pub(super) fn info<T>(fd: RawFd, value: &mut T) -> Result<usize> {
    let mut len = size_of::<T>() as u32;
    check(unsafe { bpf::bpf_obj_get_info_by_fd(fd, (value as *mut T).cast(), &mut len) })?;
    Ok(len as usize)
}

// Only the kernel's returned ABI prefix is initialized with meaningful information.
macro_rules! has {
    ($len:expr, $ty:ty, $field:ident, $obj:expr) => {
        $len >= offset_of!($ty, $field) + std::mem::size_of_val(&$obj.$field)
    };
}

pub(super) fn fdinfo(fd: RawFd) -> BTreeMap<String, String> {
    let mut text = String::new();
    if fs::File::open(format!("/proc/self/fdinfo/{fd}"))
        .and_then(|f| f.take(16385).read_to_string(&mut text))
        .is_err()
        || text.len() > 16384
    {
        return BTreeMap::new();
    }
    text.lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.to_owned(), v.trim().to_owned()))
        .collect()
}

pub(super) struct Map {
    pub fd: OwnedFd,
    pub raw: bpf::bpf_map_info,
    len: usize,
    extra: BTreeMap<String, String>,
}

impl Map {
    fn readonly_pin(path: &str) -> Result<OwnedFd> {
        ensure!(
            Path::new(path).is_absolute(),
            "Enter an absolute bpffs pin path."
        );
        let path = CString::new(path)?;
        let mut opts = bpf::bpf_obj_get_opts::default();
        opts.sz = size_of_val(&opts) as _;
        opts.file_flags = bpf::BPF_F_RDONLY;
        fd(unsafe { bpf::bpf_obj_get_opts(path.as_ptr(), &opts) }).context("open map pin read-only")
    }

    pub fn pinned_id(entry: &fs::File) -> Result<Option<u32>> {
        // Use the inode already opened without following user-controlled symlinks.
        let handle = Self::readonly_pin(&format!("/proc/self/fd/{}", entry.as_raw_fd()))?;
        let fields = fdinfo(handle.as_raw_fd());
        if fields.contains_key("prog_type") || fields.contains_key("link_type") {
            return Ok(None);
        }
        Ok(Some(Self::from_fd_info(handle, None, true, fields)?.raw.id))
    }

    pub fn open(id: Option<u32>, pin: Option<&str>) -> Result<Self> {
        let handle = if let Some(path) = pin {
            Self::readonly_pin(path)?
        } else {
            let id = id
                .filter(|i| *i > 0)
                .context("Specify a positive map ID or --pin PATH.")?;
            let mut opts = bpf::bpf_get_fd_by_id_opts::default();
            opts.sz = size_of_val(&opts) as _;
            opts.open_flags = bpf::BPF_F_RDONLY;
            fd(unsafe { bpf::bpf_map_get_fd_by_id_opts(id, &opts) })
                .with_context(|| format!("open map #{id} read-only"))?
        };
        Self::from_fd(handle, id, pin.is_some())
    }

    fn from_fd(handle: OwnedFd, id: Option<u32>, verify_pin: bool) -> Result<Self> {
        let fields = fdinfo(handle.as_raw_fd());
        Self::from_fd_info(handle, id, verify_pin, fields)
    }

    fn from_fd_info(
        handle: OwnedFd,
        id: Option<u32>,
        verify_pin: bool,
        extra: BTreeMap<String, String>,
    ) -> Result<Self> {
        let flags = unsafe { libc::fcntl(handle.as_raw_fd(), libc::F_GETFL) };
        ensure!(
            flags >= 0 && flags & libc::O_ACCMODE == libc::O_RDONLY,
            "Kernel map descriptor is not read-only."
        );
        let mut raw = bpf::bpf_map_info::default();
        let len = info(handle.as_raw_fd(), &mut raw)?;
        ensure!(
            has!(len, bpf::bpf_map_info, id, raw) && raw.id > 0,
            "Incomplete map identity."
        );
        if verify_pin {
            ensure!(
                extra.get("map_id").and_then(|x| x.parse().ok()) == Some(raw.id)
                    && extra.get("map_type").and_then(|x| x.parse().ok()) == Some(raw.type_),
                "Pin did not yield a verified map FD."
            );
        }
        if let Some(expected) = id {
            ensure!(
                expected == raw.id,
                "Expected map #{expected}, opened map #{}.",
                raw.id
            );
        }
        Ok(Self {
            fd: handle,
            raw,
            len,
            extra,
        })
    }

    pub fn metadata(&self) -> Value {
        let raw = &self.raw;
        let ty = c_name(unsafe { bpf::libbpf_bpf_map_type_str(raw.type_) })
            .map(Value::String)
            .unwrap_or(json!(raw.type_));
        let mut v = json!({"id":raw.id,"type":ty,"type_number":raw.type_});
        macro_rules! copy {
            ($field:ident, $key:literal) => {
                if has!(self.len, bpf::bpf_map_info, $field, raw) {
                    v[$key] = json!(raw.$field);
                }
            };
        }
        copy!(key_size, "bytes_key");
        copy!(value_size, "bytes_value");
        copy!(max_entries, "max_entries");
        copy!(map_flags, "flags");
        copy!(ifindex, "ifindex");
        copy!(btf_id, "btf_id");
        copy!(btf_key_type_id, "btf_key_type_id");
        copy!(btf_value_type_id, "btf_value_type_id");
        copy!(netns_dev, "netns_dev");
        copy!(netns_ino, "netns_ino");
        copy!(map_extra, "map_extra");
        if has!(self.len, bpf::bpf_map_info, name, raw) {
            v["name"] = json!(name(&raw.name));
        }
        if self.extra.get("map_id").and_then(|s| s.parse().ok()) == Some(raw.id) {
            for (field, key) in [
                ("frozen", "frozen"),
                ("memlock", "bytes_memlock"),
                ("owner_prog_type", "owner_prog_type"),
                ("owner_jited", "owner_jited"),
            ] {
                if let Some(n) = self.extra.get(field).and_then(|s| s.parse::<u64>().ok()) {
                    match field {
                        "frozen" if n > 1 => (),
                        "owner_jited" => {
                            if n <= 1 {
                                v[key] = json!(n == 1);
                            }
                        }
                        "owner_prog_type" => {
                            v[key] = c_name(unsafe { bpf::libbpf_bpf_prog_type_str(n as _) })
                                .map(Value::String)
                                .unwrap_or(json!(n))
                        }
                        _ => v[key] = json!(n),
                    }
                }
            }
        }
        v
    }

    pub fn pin_metadata(&self) -> Value {
        let m = self.metadata();
        let mut v = json!({});
        for k in [
            "id",
            "type",
            "name",
            "bytes_key",
            "bytes_value",
            "max_entries",
            "flags",
            "frozen",
        ] {
            if let Some(x) = m.get(k) {
                v[k] = x.clone();
            }
        }
        v
    }

    pub fn identity(&self, pin: Option<&str>) -> Result<Value> {
        let m = self.metadata();
        for key in ["name", "bytes_key", "bytes_value", "max_entries"] {
            ensure!(m.get(key).is_some(), "Kernel map info lacks {key}.");
        }
        let host = super::scope();
        let mut v = json!({"id":m["id"],"type":m["type"],"name":m["name"],"key_bytes":m["bytes_key"],"value_bytes":m["bytes_value"],
            "max_entries":m["max_entries"],"node":host["node"],"boot_id":host["boot_id"]});
        ensure!(
            v["boot_id"].is_string(),
            "Cannot establish the local boot identity."
        );
        if let Some(p) = pin {
            v["pin_path"] = json!(p);
        }
        Ok(v)
    }
}

pub(super) fn next(role: &str, cursor: u32) -> io::Result<u32> {
    let mut id = 0;
    let rc = unsafe {
        if role == "maps" {
            bpf::bpf_map_get_next_id(cursor, &mut id)
        } else {
            bpf::bpf_prog_get_next_id(cursor, &mut id)
        }
    };
    check(rc)?;
    Ok(id)
}

pub(super) fn program(id: u32, remaining: usize) -> Result<(Value, Option<anyhow::Error>)> {
    let handle = fd(unsafe { bpf::bpf_prog_get_fd_by_id(id) })?;
    let raw_fd = handle.as_raw_fd();
    let mut raw = bpf::bpf_prog_info::default();
    let len = info(raw_fd, &mut raw)?;
    ensure!(
        has!(len, bpf::bpf_prog_info, id, raw) && raw.id == id,
        "Program identity changed."
    );
    let ty = c_name(unsafe { bpf::libbpf_bpf_prog_type_str(raw.type_) })
        .map(Value::String)
        .unwrap_or(json!(raw.type_));
    let mut v = json!({"id":id,"type":ty,"type_number":raw.type_});
    if has!(len, bpf::bpf_prog_info, tag, raw) {
        v["tag"] = json!(super::hex(&raw.tag));
    }
    if has!(len, bpf::bpf_prog_info, name, raw) {
        let short = name(&raw.name);
        v["name_source"] = json!("kernel");
        v["name"] = json!(short);
        if short.len() == 15
            && has!(len, bpf::bpf_prog_info, nr_func_info, raw)
            && raw.nr_func_info > 0
            && raw.btf_id > 0
        {
            if let Some(full) = program_name(raw_fd, id, raw.btf_id).filter(|x| {
                x.starts_with(&short)
                    && x.len() > short.len()
                    && x.len() <= 1024
                    && !x.chars().any(char::is_control)
            }) {
                v["short_name"] = json!(short);
                v["name"] = json!(full);
                v["name_source"] = json!("btf");
            }
        }
    }
    let refs = if has!(len, bpf::bpf_prog_info, map_ids, raw) {
        references(&raw, remaining, |ids| {
            let mut r = bpf::bpf_prog_info {
                map_ids: ids.as_mut_ptr() as u64,
                nr_map_ids: ids.len() as u32,
                ..Default::default()
            };
            let n = info(raw_fd, &mut r)
                .context("read map references on the held program descriptor")?;
            ensure!(
                has!(n, bpf::bpf_prog_info, map_ids, r),
                "Program reference fields unavailable."
            );
            Ok(r)
        })
    } else {
        Err(anyhow!("Program reference fields unavailable."))
    };
    match refs {
        Ok(ids) => {
            v["map_ids"] = json!(ids);
            Ok((v, None))
        }
        Err(e) => Ok((v, Some(e))),
    }
}

/// BPF_PROG_BIND_MAP can grow the list between the count and list calls.
fn references(
    first: &bpf::bpf_prog_info,
    budget: usize,
    mut query: impl FnMut(&mut [u32]) -> Result<bpf::bpf_prog_info>,
) -> Result<Vec<u32>> {
    let mut n = first.nr_map_ids as usize;
    for _ in 0..3 {
        ensure!(
            n <= budget,
            "Reference count exceeds the remaining sample budget."
        );
        if n == 0 {
            return Ok(vec![]);
        }
        let mut ids = vec![0; n];
        let current = query(&mut ids)?;
        ensure!(
            current.id == first.id && current.tag == first.tag,
            "Program identity changed on the held descriptor."
        );
        n = current.nr_map_ids as usize;
        if n <= ids.len() {
            ids.truncate(n);
            ensure!(
                !ids.contains(&0),
                "Kernel returned an invalid map reference."
            );
            return Ok(ids);
        }
    }
    bail!("Program map reference count grew during every lookup.")
}

fn program_name(fd: RawFd, id: u32, btf_id: u32) -> Option<String> {
    let mut fi = bpf::bpf_func_info::default();
    let mut r = bpf::bpf_prog_info {
        func_info_rec_size: size_of_val(&fi) as u32,
        nr_func_info: 1,
        func_info: &mut fi as *mut _ as u64,
        ..Default::default()
    };
    let n = info(fd, &mut r).ok()?;
    if !has!(n, bpf::bpf_prog_info, nr_func_info, r)
        || r.id != id
        || r.btf_id != btf_id
        || r.nr_func_info == 0
        || fi.insn_off != 0
        || fi.type_id == 0
    {
        return None;
    }
    unsafe {
        let btf = bpf::btf__load_from_kernel_by_id(btf_id);
        if btf.is_null() || bpf::libbpf_get_error(btf.cast()) != 0 {
            return None;
        }
        let typ = bpf::btf__type_by_id(btf, fi.type_id);
        let full = if !typ.is_null() && ((*typ).info >> 24) & 31 == 12 {
            c_name(bpf::btf__name_by_offset(btf, (*typ).name_off))
        } else {
            None
        };
        bpf::btf__free(btf);
        full
    }
}

pub(super) fn bounded_cpu_ids(s: &str, count: usize) -> Result<Vec<u32>> {
    let mut ids = Vec::with_capacity(count);
    for item in s.trim().split(',') {
        let (first, last) = item.split_once('-').unwrap_or((item, item));
        let first: u32 = first.parse()?;
        let last: u32 = last.parse()?;
        ensure!(
            last >= first
                && u64::from(last) - u64::from(first) < count as u64
                && ids.last().is_none_or(|n| *n < first),
            "Invalid possible CPU list."
        );
        ids.extend(first..=last);
        ensure!(ids.len() <= count, "Possible CPU list differs from libbpf.");
    }
    ensure!(ids.len() == count, "Possible CPU list differs from libbpf.");
    Ok(ids)
}

/// LOOKUP_ELEM has no destination length. A guard page makes a stale per-CPU
/// size fail at the syscall boundary instead of overwriting adjacent memory.
pub(super) struct Buffer {
    base: *mut libc::c_void,
    total: usize,
    start: *mut u8,
    size: usize,
}
impl Buffer {
    pub fn new(size: usize) -> Result<Self> {
        ensure!(size > 0 && size <= 65536, "Unsupported value size.");
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        ensure!(page > 0, "Cannot determine page size.");
        let page = page as usize;
        let usable = size.div_ceil(page) * page;
        let total = usable + page;
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if base == libc::MAP_FAILED {
            return Err(anyhow!(io::Error::last_os_error()));
        }
        let end = unsafe { base.cast::<u8>().add(usable) };
        if unsafe { libc::mprotect(end.cast(), page, libc::PROT_NONE) } != 0 {
            let error = io::Error::last_os_error();
            unsafe { libc::munmap(base, total) };
            bail!(error);
        }
        Ok(Self {
            base,
            total,
            start: unsafe { end.sub(size) },
            size,
        })
    }
    pub fn bytes(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.start, self.size) }
    }
}
impl Drop for Buffer {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.base, self.total) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn possible_cpu_list_matches_count_without_assuming_contiguous_ids() {
        assert_eq!(bounded_cpu_ids("0,2-3,7\n", 4).unwrap(), [0, 2, 3, 7]);
        for s in ["0-4294967295", "0-1,1-2", "1-0", "0,5", ""] {
            assert!(bounded_cpu_ids(s, 4).is_err(), "{s}");
        }
    }

    #[test]
    fn absent_abi_fields_remain_unknown() {
        let fd: OwnedFd = fs::File::open("/dev/null").unwrap().into();
        let raw = bpf::bpf_map_info {
            id: 7,
            type_: 1,
            ..Default::default()
        };
        let object = Map {
            fd,
            raw,
            len: 8,
            extra: BTreeMap::new(),
        };
        let m = object.metadata();
        assert_eq!(m["id"], 7);
        assert!(m.get("bytes_key").is_none());
        assert!(m.get("flags").is_none());
    }
    #[test]
    fn writable_descriptors_are_rejected_and_failed_queries_close_the_held_fd() {
        let f = tempfile::NamedTempFile::new().unwrap();
        for writable in [false, true] {
            let source = fs::OpenOptions::new()
                .read(true)
                .write(writable)
                .open(f.path())
                .unwrap();
            let proc_path = format!("/proc/self/fd/{}", source.as_raw_fd());
            let message = Map::from_fd(source.into(), Some(11), false)
                .err()
                .unwrap()
                .to_string();
            assert_eq!(message.contains("not read-only"), writable);
            assert_ne!(fs::read_link(proc_path).ok().as_deref(), Some(f.path()));
        }
    }
    #[test]
    fn returned_reference_count_can_grow_then_shrink_but_ids_remain_verified() {
        let first = bpf::bpf_prog_info {
            id: 9,
            nr_map_ids: 1,
            tag: [1; 8],
            ..Default::default()
        };
        let mut calls = 0;
        let ids = references(&first, 4, |buffer| {
            calls += 1;
            let mut info = first;
            if calls == 1 {
                assert_eq!(buffer.len(), 1);
                info.nr_map_ids = 3;
            } else {
                assert_eq!(buffer.len(), 3);
                info.nr_map_ids = 2;
                buffer[..2].copy_from_slice(&[5, 6]);
            }
            Ok(info)
        })
        .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(ids, [5, 6]);
        assert!(references(&first, 0, |_| panic!("exceeded budget")).is_err());
        assert!(references(&first, 1, |_| Ok(first)).is_err()); // returned ID of zero
        assert!(references(&first, 1, |b| {
            b[0] = 4;
            let mut changed = first;
            changed.tag = [9; 8];
            Ok(changed)
        })
        .is_err());
        assert!(references(&first, 1, |_| Err(io::Error::from_raw_os_error(
            libc::EPERM
        )
        .into()))
        .is_err());
        let empty = bpf::bpf_prog_info {
            nr_map_ids: 0,
            ..first
        };
        assert!(references(&empty, 0, |_| panic!("zero needs no query"))
            .unwrap()
            .is_empty());
    }
}
