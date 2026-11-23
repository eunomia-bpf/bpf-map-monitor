//! Live Linux event and measurement sources.
use anyhow::Result;
#[cfg(target_os = "linux")]
mod hash;
#[cfg(target_os = "linux")]
mod lifecycle;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod operations;
#[cfg(target_os = "linux")]
mod pressure;
#[cfg(target_os = "linux")]
mod replacements;
#[cfg(target_os = "linux")]
mod stream;

pub fn run(a: &crate::args::Args) -> Result<i32> {
    #[cfg(target_os = "linux")]
    {
        let path: Vec<_> = a.route.iter().map(String::as_str).collect();
        match path.as_slice() {
            ["trace", "lifecycle"] | ["maps", "record"] => return lifecycle::record(a),
            ["trace", "replacements"] => return replacements::record(a),
            ["maps", "trace"] if a.get("source") == Some("slot-publications") => {
                return replacements::record(a)
            }
            ["maps", "trace"] | ["trace", "operations"] => {
                anyhow::ensure!(
                    a.get("slot").is_none(),
                    "--slot requires --source slot-publications"
                );
                return operations::record(a, false);
            }
            ["stats", "operations"] | ["maps", "stats"] => {
                anyhow::ensure!(
                    !(a.flag("failures") && a.get("format") == Some("jsonl")),
                    "Use --failures with a text or JSON report."
                );
                return if a.get("source") == Some("hash-endpoints") {
                    hash::record(a)
                } else {
                    operations::record(a, true)
                };
            }
            ["stats", kind @ ("occupancy" | "drops")] => return pressure::record(a, kind),
            ["maps", "occupancy"] => return pressure::legacy(a),
            _ => (),
        }
    }
    anyhow::bail!("{} requires a live Linux BPF source.", a.route.join(" "))
}
