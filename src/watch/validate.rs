use super::*;

pub(super) fn schedule(period: f64, span: f64) -> Result<(u64, u64)> {
    ensure!(
        (0.1..=3600.).contains(&period) && (0.1..=3600.).contains(&span),
        "Sampling interval and duration must be between 100ms and 1h."
    );
    let (period, span) = ((period * 1e9).round() as u64, (span * 1e9).round() as u64);
    ensure!(
        span.div_ceil(period) <= 3600,
        "The window exceeds 3600 scheduled reads."
    );
    Ok((period, span))
}
fn size(row: &Value, k: &str, max: u64) -> Result<usize> {
    let n = uint(row, k)?;
    ensure!((1..=max).contains(&n), "Invalid {k} in map identity.");
    Ok(n as usize)
}
fn stamp(v: &Value, k: &str) -> Result<()> {
    ensure!(
        v[k].as_str().is_some_and(|s| s.len() <= 64
            && !s.chars().any(char::is_control)
            && chrono::DateTime::parse_from_rfc3339(s).is_ok()),
        "Invalid {k} timestamp."
    );
    Ok(())
}
fn identity(h: &Value, strict: bool) -> Result<()> {
    let m = &h["map"];
    size(m, "id", u32::MAX.into())?;
    let n = size(m, "key_bytes", 512)?;
    let bytes = size(m, "value_bytes", 65536)?;
    let kind = m["type"].as_str().context("Missing map type.")?;
    ensure!(
        matches!(
            kind,
            "hash"
                | "percpu_hash"
                | "lru_hash"
                | "lru_percpu_hash"
                | "hash_of_maps"
                | "array"
                | "prog_array"
                | "percpu_array"
                | "array_of_maps"
        ),
        "Unsupported point-read map type."
    );
    ensure!(
        m["name"].as_str().is_some_and(
            |s| s.chars().count() <= 256 && (!strict || !s.chars().any(char::is_control))
        ) && ["node", "boot_id"]
            .iter()
            .all(|k| m[*k].as_str().is_some_and(|s| !s.is_empty()
                && s.chars().count() <= 4096
                && (!strict || !s.chars().any(char::is_control)))),
        "Invalid map identity."
    );
    ensure!(
        uint(m, "max_entries")? <= u64::from(u32::MAX),
        "Invalid map capacity."
    );
    if let Some(pin) = m.get("pin_path") {
        ensure!(
            pin.as_str()
                .is_some_and(|s| !s.is_empty() && s.len() <= 4096 && !s.contains('\0')),
            "Invalid pin path."
        );
    }
    ensure!(hex(&h["key_hex"], n), "Invalid key bytes.");
    ensure!(
        reference(&m["type"]).is_none() || bytes == 4,
        "Object references require four bytes."
    );
    Ok(())
}
fn hex(v: &Value, n: usize) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == 2 * n
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
fn word(v: &Value, big: bool) -> Result<u64> {
    let bytes: [u8; 4] = unhex(v.as_str().context("Missing object ID bytes.")?)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Expected a four-byte ID."))?;
    Ok(u64::from(if big {
        u32::from_be_bytes(bytes)
    } else {
        u32::from_le_bytes(bytes)
    }))
}
fn possible(cpus: &Value, size: usize) -> Result<Vec<u64>> {
    let values = cpus.as_array().context("Missing possible CPU IDs.")?;
    ensure!(
        !values.is_empty() && values.len() <= 65536 / (size.div_ceil(8) * 8),
        "Invalid number of CPU slots."
    );
    let ids = values
        .iter()
        .map(|v| {
            v.as_u64()
                .filter(|i| *i <= u64::from(u32::MAX))
                .context("Invalid CPU ID.")
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        ids.windows(2).all(|x| x[0] < x[1]),
        "CPU IDs must be ordered and unique."
    );
    Ok(ids)
}
fn value(r: &Value, m: &Value, cpus: &[u64], big: bool) -> Result<()> {
    let state = r["state"].as_str().context("Missing read state.")?;
    let width = uint(m, "value_bytes")? as usize;
    let fields = [
        "value_hex",
        "cpu_values",
        "referenced_object",
        "errno",
        "error",
    ]
    .into_iter()
    .filter(|k| r.get(k).is_some())
    .collect::<Vec<_>>();
    let ok = match state {
        "absent" => fields.is_empty(),
        "unavailable" => {
            r["error"].as_str().is_some_and(|s| {
                !s.is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control)
            }) && ((fields == ["errno", "error"]
                && r["errno"].as_u64().is_some_and(|e| (1..=4095).contains(&e)))
                || (fields == ["value_hex", "errno", "error"]
                    && reference(&m["type"]).is_some()
                    && r["errno"].is_null()
                    && r["value_hex"] == "00000000"))
        }
        "present" if !cpus.is_empty() => {
            fields == ["cpu_values"]
                && r["cpu_values"].as_array().is_some_and(|v| {
                    v.len() == cpus.len()
                        && v.iter()
                            .zip(cpus)
                            .all(|(x, c)| x["cpu"].as_u64() == Some(*c) && hex(&x["hex"], width))
                })
        }
        "present" if reference(&m["type"]).is_some() => {
            let obj = &r["referenced_object"];
            fields == ["value_hex", "referenced_object"]
                && hex(&r["value_hex"], 4)
                && obj["kind"].as_str() == reference(&m["type"])
                && obj["id"]
                    .as_u64()
                    .is_some_and(|id| id > 0 && word(&r["value_hex"], big).ok() == Some(id))
        }
        "present" => fields == ["value_hex"] && hex(&r["value_hex"], width),
        _ => false,
    };
    ensure!(ok, "Read state, bytes and map identity disagree.");
    Ok(())
}
pub(super) fn stream(rows: &[Value]) -> Result<()> {
    let h = rows.first().context("Missing key watch header.")?;
    identity(h, true)?;
    ensure!(
        h["record"] == "ready"
            && h["schema"] == SCHEMA
            && matches!(h["byte_order"].as_str(), Some("big" | "little")),
        "Invalid key-watch header."
    );
    stamp(h, "started_at")?;
    let m = &h["map"];
    let big = h["byte_order"] == "big";
    if array(&m["type"]) {
        ensure!(
            uint(h, "index")? == word(&h["key_hex"], big)?
                && uint(h, "index")? < uint(m, "max_entries")?,
            "Array index disagrees with the recorded key."
        )
    } else {
        ensure!(h.get("index").is_none(), "Unexpected index on a hash map.")
    }
    let cpus = if per_cpu(&m["type"]) {
        possible(&h["possible_cpus"], uint(m, "value_bytes")? as usize)?
    } else {
        ensure!(h.get("possible_cpus").is_none(), "Unexpected CPU list.");
        vec![]
    };
    if let Some(field) = h.get("counter") {
        Field::bind(&Args::default(), m, field)?;
    }
    if let Some(tail) = h.get("unreadable_tail_bytes") {
        ensure!(
            tail.as_u64().is_some_and(|x| x <= 1048576),
            "Invalid tail length."
        );
    }
    let (period, span) = schedule(
        h["interval_seconds"]
            .as_f64()
            .context("Missing sampling interval.")?,
        h["duration_seconds"]
            .as_f64()
            .context("Missing duration.")?,
    )?;
    let (mut seq, mut unavailable, mut last) = (0, 0, 0);
    for (n, r) in rows.iter().skip(1).enumerate() {
        stamp(r, "finished_at")?;
        if r["record"] == "end" {
            let elapsed = uint(r, "elapsed_ns")?;
            let omit = u64::from(r["reason"] == "byte limit");
            let due = span
                .div_ceil(period)
                .min((elapsed / period).saturating_add(1));
            ensure!(
                n + 2 == rows.len()
                    && h.get("unreadable_tail_bytes").is_none()
                    && matches!(
                        r["reason"].as_str(),
                        Some("duration" | "stopped" | "byte limit")
                    )
                    && (r["reason"] != "duration" || elapsed >= span)
                    && elapsed >= last
                    && uint(r, "samples")? == n as u64
                    && uint(r, "unavailable")? == unavailable
                    && uint(r, "omitted")? == omit
                    && due.checked_sub(n as u64 + omit) == Some(uint(r, "missed_intervals")?),
                "End counts disagree with the key-watch samples."
            );
        } else {
            ensure!(r["record"] == "sample", "Unexpected key-watch record.");
            stamp(r, "started_at")?;
            last = uint(r, "offset_ns")?;
            let slot = uint(r, "sequence")?;
            ensure!(
                last < span
                    && slot == last / period
                    && slot.checked_sub(seq) == Some(uint(r, "missed_intervals")?),
                "Invalid key-watch sequence."
            );
            value(r, m, &cpus, big)?;
            seq = slot + 1;
            unavailable += u64::from(r["state"] == "unavailable");
        }
    }
    Ok(())
}
pub(super) fn points(data: &Value) -> Result<()> {
    identity(data, false)?;
    let m = &data["map"];
    let rows = data["samples"]
        .as_array()
        .context("Missing key readings.")?;
    ensure!(
        (1..=2).contains(&rows.len()),
        "Expected one or two readings."
    );
    let mut last = 0;
    let mut previous_cpus = None;
    let mut orders = vec![false, true];
    for r in rows {
        stamp(r, "started_at")?;
        stamp(r, "finished_at")?;
        let off = uint(r, "offset_ns")?;
        ensure!(off >= last, "Read times decreased.");
        last = off;
        let cpus = if per_cpu(&m["type"]) && r["state"] == "present" {
            let ids = json!(r["cpu_values"]
                .as_array()
                .context("Missing CPU readings.")?
                .iter()
                .map(|v| &v["cpu"])
                .collect::<Vec<_>>());
            let ids = possible(&ids, uint(m, "value_bytes")? as usize)?;
            ensure!(
                previous_cpus.as_ref().is_none_or(|old| *old == ids),
                "CPU identities changed between point reads."
            );
            previous_cpus = Some(ids.clone());
            ids
        } else {
            vec![]
        };
        orders.retain(|&big| {
            (!array(&m["type"])
                || word(&data["key_hex"], big)
                    .ok()
                    .zip(m["max_entries"].as_u64())
                    .is_some_and(|(i, n)| i < n))
                && value(r, m, &cpus, big).is_ok()
        });
        ensure!(
            !orders.is_empty(),
            "Invalid saved map value or object reference."
        );
    }
    if rows.len() == 2 {
        let (label, cpus) = compare(&rows[0], &rows[1]);
        ensure!(
            data["comparison"] == label && data["changed_cpus"] == cpus,
            "Comparison disagrees with saved readings."
        )
    } else {
        ensure!(
            data.get("comparison").is_none() && data.get("changed_cpus").is_none(),
            "Unexpected comparison on one reading."
        )
    }
    Ok(())
}
pub(crate) fn compare(a: &Value, b: &Value) -> (&'static str, Value) {
    let states = (&a["state"], &b["state"]);
    if states.0 == "unavailable" || states.1 == "unavailable" {
        return ("unknown", Value::Null);
    }
    if states.0 != states.1 {
        return (
            if states.1 == "present" {
                "appeared"
            } else {
                "disappeared"
            },
            Value::Null,
        );
    }
    if states.0 == "absent" {
        return ("absent at both reads", Value::Null);
    }
    if a.get("referenced_object").is_some() {
        return (
            if a["referenced_object"] == b["referenced_object"] {
                "same object ID"
            } else {
                "different object IDs"
            },
            Value::Null,
        );
    }
    if let (Some(old), Some(now)) = (a["cpu_values"].as_array(), b["cpu_values"].as_array()) {
        if old
            .iter()
            .map(|x| &x["cpu"])
            .ne(now.iter().map(|x| &x["cpu"]))
        {
            return ("unknown", Value::Null);
        }
        let cpus = old
            .iter()
            .zip(now)
            .filter(|(x, y)| x["hex"] != y["hex"])
            .map(|(x, _)| &x["cpu"])
            .collect::<Vec<_>>();
        return (
            if cpus.is_empty() {
                "equal bytes"
            } else {
                "different bytes"
            },
            json!(cpus),
        );
    }
    (
        if a["value_hex"] == b["value_hex"] {
            "equal bytes"
        } else {
            "different bytes"
        },
        Value::Null,
    )
}
