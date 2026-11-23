//! Decode only an application-declared field. Adjacent per-CPU values must
//! increase individually before a rate for the entire map value is meaningful.
use super::*;
pub(super) struct Field {
    pub(super) wire: Value,
    width: usize,
    offset: usize,
    little: bool,
}
impl Field {
    pub(super) fn bind(a: &Args, map: &Value, saved: &Value) -> Result<Self> {
        let supplied = ["encoding", "unit", "offset"]
            .iter()
            .any(|k| a.get(k).is_some());
        let wire = if supplied {
            json!({"encoding":a.get("encoding"),"unit":a.get("unit"),"offset_bytes":a.get("offset").map(str::parse::<u64>).transpose()?})
        } else {
            saved.clone()
        };
        ensure!(
            wire.as_object().is_some_and(|o| o.len() == 3) && wire.get("offset_bytes").is_some(),
            "Declare the counter using --as ENCODING and --unit UNIT."
        );
        let encoding = wire["encoding"]
            .as_str()
            .context("Choose an unsigned integer encoding.")?;
        let width = match encoding {
            "u8" => 1,
            "u16le" | "u16be" => 2,
            "u32le" | "u32be" => 4,
            "u64le" | "u64be" => 8,
            _ => bail!("Unsupported counter encoding."),
        };
        let little = !encoding.ends_with("be");
        let unit = wire["unit"].as_str().context("Specify --unit.")?;
        let len = unit.chars().count();
        ensure!(
            (1..=32).contains(&len)
                && unit.trim() == unit
                && !unit.chars().any(char::is_control)
                && unit
                    .encode_utf16()
                    .map(|v| if (32..127).contains(&v) { 1 } else { 6 })
                    .sum::<usize>()
                    <= 192,
            "Use a printable unit of 1–32 characters."
        );
        ensure!(
            reference(&map["type"]).is_none(),
            "Object IDs cannot be interpreted as application counters."
        );
        let size = uint(map, "value_bytes")? as usize;
        let offset = if wire["offset_bytes"].is_null() {
            ensure!(
                size == width,
                "Specify --offset for a field inside a larger map value."
            );
            0
        } else {
            let n = uint(&wire, "offset_bytes")?;
            ensure!(n < 65536, "Field offset is too large.");
            n as usize
        };
        ensure!(
            offset + width <= size,
            "Counter field extends beyond the map value."
        );
        Ok(Self {
            wire,
            width,
            offset,
            little,
        })
    }
    fn decode(&self, s: &Value) -> Result<u64> {
        let s = s
            .as_str()
            .and_then(|s| s.get(2 * self.offset..2 * (self.offset + self.width)))
            .context("Missing counter bytes.")?;
        let bytes = unhex(s)?;
        Ok(if self.little {
            bytes.iter().rev().fold(0, |n, b| (n << 8) | u64::from(*b))
        } else {
            bytes.iter().fold(0, |n, b| (n << 8) | u64::from(*b))
        })
    }
    fn components(&self, row: &Value) -> Result<Vec<(Option<u64>, u64)>> {
        if let Some(cpus) = row["cpu_values"].as_array() {
            cpus.iter()
                .map(|v| Ok((Some(uint(v, "cpu")?), self.decode(&v["hex"])?)))
                .collect()
        } else {
            Ok(vec![(None, self.decode(&row["value_hex"])?)])
        }
    }
    pub(super) fn interval(&self, previous: Option<&Value>, now: &Value) -> Result<Value> {
        let mut out = json!({"sequence":now["sequence"],"started_at":now["started_at"],"offset_ns":now["offset_ns"],"missed_intervals":now["missed_intervals"],"state":now["state"],"value":null,"elapsed_ns":null,"delta":null,"rate_per_second":null});
        if now["state"] != "present" {
            if let Some(e) = now.get("error") {
                out["error"] = e.clone();
            }
            return Ok(out);
        }
        let values = self.components(now)?;
        out["value"] = json!(values.iter().map(|(_, v)| u128::from(*v)).sum::<u128>());
        let Some(old) = previous.filter(|r| r["state"] == "present") else {
            out["state"] = json!("baseline");
            return Ok(out);
        };
        let elapsed = i128::from(uint(now, "offset_ns")?) - i128::from(uint(old, "offset_ns")?);
        out["elapsed_ns"] = json!(elapsed);
        if elapsed <= 0 || now["missed_intervals"] != 0 {
            out["state"] = json!("gap");
            return Ok(out);
        }
        let prior = self.components(old)?;
        if values.iter().map(|x| x.0).ne(prior.iter().map(|x| x.0)) {
            out["state"] = json!("cpu-set-changed");
            return Ok(out);
        }
        let mut decreased = Vec::new();
        let mut delta = 0_u128;
        for ((cpu, n), (_, before)) in values.iter().zip(prior) {
            if let Some(d) = n.checked_sub(before) {
                delta += u128::from(d)
            } else {
                decreased.push(cpu)
            }
        }
        if decreased.is_empty() {
            out["state"] = json!("measured");
            out["delta"] = json!(delta);
            out["rate_per_second"] = json!(delta as f64 * 1e9 / elapsed as f64);
        } else {
            out["state"] = json!("decreased");
            if now.get("cpu_values").is_some() {
                let known = values.len() - decreased.len();
                out["decreased_cpus"] = json!(decreased);
                out["known_components"] = json!(known);
                out["known_component_delta"] = json!((known > 0).then_some(delta));
            }
        }
        Ok(out)
    }
}
