use super::input::*;
use anyhow::{bail, ensure, Result};
use serde_json::{json, Value};

fn small(v: &Value) -> bool {
    v.as_u64().is_some_and(|x| u32::try_from(x).is_ok())
}
fn text(v: &Value, limit: usize) -> bool {
    v.as_str()
        .is_some_and(|s| !s.is_empty() && s.chars().count() <= limit && printable(s))
}
fn error(v: &Value) -> Result<&str> {
    ensure!(
        fields(v, &["message", "errno"])
            && text(&v["message"], 256)
            && (v["errno"].is_null()
                || v["errno"].as_u64().is_some_and(|x| (1..=4095).contains(&x))),
        "invalid native inventory error"
    );
    string(v, "message")
}
fn metadata(m: &Value, pid: &Value, role: &str) -> Result<()> {
    let program = role == "programs";
    ensure!(
        m["id"] == *pid
            && small(&m["type_number"])
            && (text(&m["type"], 128) || m["type"] == m["type_number"]),
        "invalid native object identity or type"
    );
    for (key, v) in m.as_object().unwrap() {
        let ok = match key.as_str() {
            "id" | "type" | "type_number" => true,
            "name" => v
                .as_str()
                .is_some_and(|s| s.chars().count() <= 1024 && printable(s)),
            "flags" | "bytes_key" | "bytes_value" | "max_entries" | "ifindex" | "btf_id"
            | "btf_key_type_id" | "btf_value_type_id" => !program && small(v),
            "netns_dev" | "netns_ino" | "map_extra" | "bytes_memlock" => !program && v.is_u64(),
            "frozen" => !program && v.as_u64().is_some_and(|n| n <= 1),
            "owner_prog_type" => !program && (text(v, 128) || small(v)),
            "owner_jited" => !program && v.is_boolean(),
            "tag" => program && hex(v, 16),
            "map_ids" => program && v.as_array().is_some_and(|a| a.iter().all(id)),
            "name_source" => program && matches!(v.as_str(), Some("btf" | "kernel")),
            "short_name" => {
                program
                    && text(v, 15)
                    && m["name"]
                        .as_str()
                        .is_some_and(|s| s.starts_with(v.as_str().unwrap()))
            }
            _ => false,
        };
        ensure!(ok, "invalid native metadata field {key}");
    }
    if program {
        ensure!(
            m.get("name").is_some() == m.get("name_source").is_some()
                && (m.get("short_name").is_some() == (m["name_source"] == "btf")),
            "invalid program name provenance"
        )
    }
    Ok(())
}
pub fn rows(v: &Value, role: &str, source: &mut Value) -> Result<Vec<Value>> {
    let arr = objects(&v["rows"])?;
    let stop = string(v, "stop")?;
    ensure!(
        fields(v, &["role", "rows", "stop", "error"])
            && v["role"] == role
            && arr.len() <= 4096
            && (v["error"].is_null() != (stop == "error")),
        "invalid native inventory scope or stop reason"
    );
    let mut issue = match stop {
        "end" => String::new(),
        "time_limit" => "Inventory time limit reached.".into(),
        "byte_limit" => "Inventory output limit reached.".into(),
        "object_limit" => "Inventory object limit reached.".into(),
        "error" => error(&v["error"])?.into(),
        _ => bail!("unknown native inventory stop reason"),
    };
    let mut last = 0;
    let mut gaps = 0;
    let mut refs = 0;
    let mut out = vec![];
    for r in arr {
        ensure!(
            id(&r["id"]) && r["id"].as_u64().unwrap() > last,
            "native object IDs must be positive and strictly increasing"
        );
        last = r["id"].as_u64().unwrap();
        let meta = match r["state"].as_str() {
            Some("vanished" | "unreadable") => {
                ensure!(
                    fields(r, &["id", "state", "error"])
                        && ((r["state"] == "vanished") == (r["error"]["errno"] == 2)),
                    "invalid vanished object"
                );
                let reason = error(&r["error"])?;
                gaps += 1;
                let mut m = json!({"id":last,"metadata_state":r["state"],"metadata_error":reason});
                if role == "programs" {
                    m["map_refs_check"] = json!({"status":"unavailable","reason":reason})
                }
                m
            }
            Some("read") => {
                ensure!(
                    fields(r, &["id", "state", "metadata"])
                        || fields(r, &["id", "state", "metadata", "refs_error"]),
                    "invalid native read record"
                );
                let mut m = r["metadata"].clone();
                metadata(&m, &r["id"], role)?;
                if role == "programs" {
                    ensure!(
                        m.get("map_ids").is_some() != r.get("refs_error").is_some(),
                        "program needs a reference list or a query error"
                    );
                    m["map_refs_check"] = if let Some(list) = m["map_ids"].as_array() {
                        refs += list.len();
                        ensure!(refs <= 32768, "native reference budget exceeded");
                        json!({"status":"verified","reason":null})
                    } else {
                        json!({"status":"unavailable","reason":error(&r["refs_error"])?})
                    };
                } else {
                    ensure!(
                        r.get("refs_error").is_none(),
                        "map cannot carry failed program query"
                    )
                }
                m
            }
            _ => bail!("invalid native object record"),
        };
        out.push(meta)
    }
    if gaps > 0 {
        if !issue.is_empty() {
            issue.push(' ')
        }
        issue += &format!("{gaps} enumerated object(s) could not be inspected.")
    }
    source["status"] = json!(if issue.is_empty() {
        "ok"
    } else if out.is_empty() && stop == "error" {
        "unavailable"
    } else {
        "partial"
    });
    source["reason"] = if issue.is_empty() {
        Value::Null
    } else {
        issue.into()
    };
    source["stop"] = stop.into();
    source["enumerated"] = out.len().into();
    source["unreadable"] = gaps.into();
    Ok(out)
}
