#[cfg(target_os = "linux")]
use super::{hex, now};
#[cfg(any(target_os = "linux", test))]
use anyhow::ensure;
use anyhow::Result;
#[cfg(target_os = "linux")]
use serde_json::json;
use serde_json::Value;
#[cfg(target_os = "linux")]
use {
    super::kernel::{bounded_cpu_ids, check, Buffer, Map},
    anyhow::{bail, Context},
    libbpf_sys as bpf,
    std::{
        collections::HashSet,
        fs,
        os::fd::AsRawFd,
        time::{Duration, Instant},
    },
};

pub struct Reader {
    pub map: Value,
    pub key_hex: String,
    pub possible_cpus: Vec<u32>,
    #[cfg(target_os = "linux")]
    state: State,
}

#[cfg(target_os = "linux")]
struct State {
    object: Map,
    key: Vec<u8>,
    stride: usize,
    buffer: Buffer,
    start: Instant,
}

#[cfg(any(target_os = "linux", test))]
fn decode(s: &str) -> Result<Vec<u8>> {
    ensure!(
        s.len() <= 1024
            && !s.is_empty()
            && s.len() % 2 == 0
            && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "Use an even number of hexadecimal digits for a complete key."
    );
    Ok((0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16))
        .collect::<Result<_, _>>()?)
}

impl Reader {
    #[cfg(target_os = "linux")]
    pub fn open(
        map: Option<u32>,
        pin: Option<&str>,
        key_hex: Option<&str>,
        index: Option<u32>,
    ) -> Result<Self> {
        let object = Map::open(map, pin)?;
        let m = object.identity(pin)?;
        let raw = &object.raw;
        let ty = raw.type_;
        if ty == 11 {
            bail!("This map uses longest-prefix matching. Use bpftool map lookup for the query value, or map getnext to inspect stored keys.");
        }
        ensure!(
            matches!(ty, 1 | 2 | 3 | 5 | 6 | 9 | 10 | 12 | 13),
            "This map type has no supported point read."
        );
        let array = matches!(ty, 2 | 3 | 6 | 12);
        let key = match (key_hex, index) {
            (None, Some(i)) => {
                ensure!(
                    array && raw.key_size == 4,
                    "A decimal index requires a supported array with a four-byte key."
                );
                i.to_ne_bytes().to_vec()
            }
            (Some(s), None) => decode(s)?,
            _ => bail!("Specify one complete key or one array index."),
        };
        ensure!(
            key.len() == raw.key_size as usize && (1..=512).contains(&key.len()),
            "Expected {} key bytes (measurement limit 512).",
            raw.key_size
        );
        if array {
            let k: [u8; 4] = key
                .as_slice()
                .try_into()
                .context("Expected a four-byte array key")?;
            ensure!(
                u32::from_ne_bytes(k) < raw.max_entries,
                "Array index is outside the {} configured slots.",
                raw.max_entries
            );
        }
        if matches!(ty, 3 | 12 | 13) {
            ensure!(
                raw.value_size == 4,
                "A map or program reference requires a four-byte object ID."
            );
        }
        let per_cpu = matches!(ty, 5 | 6 | 10);
        let size = raw.value_size as usize;
        ensure!(
            (1..=65536).contains(&size),
            "Value buffer exceeds the measurement limit of 65536 bytes or is empty."
        );
        let (stride, n) = if per_cpu {
            let n = check(unsafe { bpf::libbpf_num_possible_cpus() })?;
            (size.div_ceil(8) * 8, n as usize)
        } else {
            (size, 1)
        };
        let total = stride
            .checked_mul(n)
            .filter(|n| (1..=65536).contains(n))
            .context("Value buffer exceeds the measurement limit of 65536 bytes or is empty.")?;
        let cpus = if per_cpu {
            bounded_cpu_ids(&fs::read_to_string("/sys/devices/system/cpu/possible")?, n)?
        } else {
            Vec::new()
        };
        Ok(Self {
            map: m,
            key_hex: hex(&key),
            possible_cpus: cpus,
            state: State {
                object,
                key,
                stride,
                buffer: Buffer::new(total)?,
                start: Instant::now(),
            },
        })
    }
    #[cfg(not(target_os = "linux"))]
    pub fn open(_: Option<u32>, _: Option<&str>, _: Option<&str>, _: Option<u32>) -> Result<Self> {
        super::requires_linux()
    }

    #[cfg(target_os = "linux")]
    pub fn sample(&mut self) -> Result<Value> {
        let cpus = &self.possible_cpus;
        let State {
            object,
            key,
            stride,
            buffer,
            start,
        } = &mut self.state;
        let mut v = json!({"started_at":now(),"offset_ns":start.elapsed().as_nanos() as u64});
        let bytes = buffer.bytes();
        let result = check(unsafe {
            bpf::bpf_map_lookup_elem(
                object.fd.as_raw_fd(),
                key.as_ptr().cast(),
                bytes.as_mut_ptr().cast(),
            )
        });
        v["finished_at"] = json!(now());
        match result {
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => v["state"] = json!("absent"),
            Err(e) => {
                v["state"] = json!("unavailable");
                v["errno"] = json!(e.raw_os_error());
                v["error"] = json!(e.to_string());
            }
            Ok(_) => {
                v["state"] = json!("present");
                if !cpus.is_empty() {
                    v["cpu_values"]=json!(cpus.iter().zip(bytes.chunks_exact(*stride)).map(|(cpu,b)|json!({"cpu":cpu,"hex":hex(&b[..object.raw.value_size as usize])})).collect::<Vec<_>>());
                } else {
                    v["value_hex"] = json!(hex(bytes));
                    if matches!(object.raw.type_, 3 | 12 | 13) {
                        let id = u32::from_ne_bytes(bytes[..4].try_into()?);
                        if id > 0 {
                            v["referenced_object"] = json!({"kind":if object.raw.type_==3{"program"}else{"map"},"id":id});
                        } else {
                            v["state"] = json!("unavailable");
                            v["errno"] = Value::Null;
                            v["error"] =
                                json!("Successful reference lookup returned object ID zero.");
                        }
                    }
                }
            }
        }
        Ok(v)
    }
    #[cfg(not(target_os = "linux"))]
    pub fn sample(&mut self) -> Result<Value> {
        super::requires_linux()
    }
}

#[cfg(target_os = "linux")]
pub(super) fn walk(
    map: Option<u32>,
    pin: Option<&str>,
    steps: usize,
    limit: Option<usize>,
) -> Result<Value> {
    ensure!(
        (1..=4096).contains(&steps),
        "Set a step limit between 1 and 4096."
    );
    ensure!(
        limit.is_none_or(|n| (1..=64).contains(&n)),
        "Set a key limit between 1 and 64."
    );
    let object = Map::open(map, pin)?;
    ensure!(
        matches!(object.raw.type_, 1 | 5 | 9 | 10 | 13),
        "Key walks support hash maps, LRU hash maps, their per-CPU variants, and hash-of-maps."
    );
    let size = object.raw.key_size as usize;
    ensure!(
        (1..=512).contains(&size),
        "Unsupported key size for a key walk."
    );
    let mut v = json!({"map":object.identity(pin)?,"step_limit":steps,"time_limit_ms":250,"started_at":now()});
    let start = Instant::now();
    let mut next = vec![0u8; size];
    let mut cursor = None::<Vec<u8>>;
    let mut seen = HashSet::new();
    let mut keys = Vec::new();
    let mut calls = 0;
    let mut repeats = 0;
    let mut stop = "step limit";
    for _ in 0..steps {
        if start.elapsed() >= Duration::from_millis(250) {
            stop = "time limit";
            break;
        }
        calls += 1;
        let result = check(unsafe {
            bpf::bpf_map_get_next_key(
                object.fd.as_raw_fd(),
                cursor
                    .as_ref()
                    .map_or(std::ptr::null(), |b| b.as_ptr().cast()),
                next.as_mut_ptr().cast(),
            )
        });
        if let Err(e) = result {
            if e.raw_os_error() == Some(libc::ENOENT) {
                stop = "end of walk";
            } else {
                stop = "unavailable";
                v["errno"] = json!(e.raw_os_error());
                v["error"] = json!(e.to_string());
            }
            break;
        }
        cursor = Some(next.clone());
        if !seen.insert(next.clone()) {
            repeats += 1;
            continue;
        }
        if let Some(n) = limit {
            keys.push(hex(&next));
            if keys.len() == n {
                stop = "key limit";
                break;
            }
        }
    }
    if let Some(limit) = limit {
        v["keys_hex"] = json!(keys);
        v["key_limit"] = json!(limit);
    }
    v["distinct_keys_seen"] = json!(seen.len());
    v["repeat_visits"] = json!(repeats);
    v["calls"] = json!(calls);
    v["stop"] = json!(stop);
    v["elapsed_ns"] = json!(start.elapsed().as_nanos() as u64);
    v["finished_at"] = json!(now());
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_hex() {
        assert_eq!(decode("00fF").unwrap(), [0, 255]);
        for s in ["", "０１", "g1", "a"] {
            assert!(decode(s).is_err());
        }
    }
}
