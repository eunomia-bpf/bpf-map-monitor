//! Pin names are labels for observed map IDs in one inventory window.
use super::input::{fields, id, objects, printable, string};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path};

pub(crate) fn absolute(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 4095
        && printable(path)
        && (path == "/"
            || path[1..]
                .split('/')
                .all(|part| !matches!(part, "" | "." | "..")))
}

pub(super) fn directory(data: &Value, root: &str, source: &mut Value) -> Result<()> {
    let invalid = "invalid pin directory result";
    ensure!(
        fields(data, &["visited", "unreadable", "stop", "bindings"]),
        invalid
    );
    let visited = data["visited"]
        .as_u64()
        .filter(|&n| n <= 4096)
        .context(invalid)?;
    let unreadable = data["unreadable"]
        .as_u64()
        .filter(|&n| n <= visited)
        .context(invalid)?;
    let stop = string(data, "stop")?;
    ensure!(
        matches!(stop, "end" | "time_limit" | "byte_limit" | "entry_limit"),
        invalid
    );
    let bindings = objects(&data["bindings"])?;
    ensure!(bindings.len() as u64 + unreadable <= visited, invalid);
    let mut previous = "";
    for binding in bindings {
        let p = string(binding, "path")?;
        ensure!(
            fields(binding, &["id", "path"])
                && id(&binding["id"])
                && absolute(p)
                && p != root
                && Path::new(p).starts_with(root)
                && p > previous,
            invalid
        );
        previous = p;
    }
    source["status"] = if stop == "end" && unreadable == 0 {
        "ok"
    } else {
        "partial"
    }
    .into();
    if source["status"] == "partial" {
        source["reason"] =
            format!("Pin directory scan: {stop}, {unreadable} unreadable entries.").into();
    }
    source["visited"] = json!(visited);
    source["unreadable"] = json!(unreadable);
    source["stop"] = json!(stop);
    Ok(())
}

pub(super) fn by_map(view: &Value) -> BTreeMap<u64, Vec<String>> {
    let mut result = BTreeMap::<u64, Vec<String>>::new();
    if view["scope_verified"] != true || view["time_verified"] != true {
        return result;
    }
    let mut bindings = BTreeMap::<&str, Option<u64>>::new();
    let mut add = |id: u64, path| {
        bindings
            .entry(path)
            .and_modify(|known| {
                if *known != Some(id) {
                    *known = None;
                }
            })
            .or_insert(Some(id));
    };
    if let (Some(id), Some(path)) = (view["pinned_map"]["id"].as_u64(), view["pin_path"].as_str()) {
        add(id, path);
    }
    for row in view["maps"].as_array().into_iter().flatten() {
        if let Some(paths) = row.get("pinned").and_then(Value::as_array) {
            for path in paths
                .iter()
                .filter_map(Value::as_str)
                .filter(|p| absolute(p))
            {
                add(row["id"].as_u64().unwrap(), path);
            }
        }
    }
    for binding in view["pin_bindings"].as_array().into_iter().flatten() {
        add(
            binding["id"].as_u64().unwrap(),
            binding["path"].as_str().unwrap(),
        );
    }
    for (path, id) in bindings {
        if let Some(id) = id {
            result.entry(id).or_default().push(path.into());
        }
    }
    result
}

fn pin_label(row: &Value) -> Option<&str> {
    let kernel = row["name"].as_str().unwrap_or("");
    if kernel.is_empty() || kernel.len() == 15 {
        let mut names = row["pin_paths"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter_map(|path| path.rsplit('/').next())
            .filter(|s| !s.is_empty());
        if let Some(first) = names.next() {
            if names.all(|name| name == first) {
                return (first != kernel).then_some(first);
            }
        }
    }
    None
}

pub fn uses_pin_name(row: &Value) -> bool {
    pin_label(row).is_some()
}

pub fn display_name(row: &Value) -> String {
    pin_label(row)
        .or_else(|| row["name"].as_str().filter(|s| !s.is_empty()))
        .unwrap_or("(unnamed)")
        .into()
}

pub fn matches(row: &Value, query: &str, history: bool) -> bool {
    if query.is_empty() {
        return true;
    }
    let kind = super::inventory::display(&row["type"]).to_lowercase();
    let mut hay = format!(
        "{} {} {kind}",
        row["id"],
        row["name"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("(unnamed)")
    );
    for pin in row["pin_paths"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        hay.push(' ');
        hay.push_str(pin);
    }
    if history {
        hay.push(' ');
        hay.push_str(&row["changes"].to_string());
    }
    let hay = hay.to_lowercase();
    query.to_lowercase().split_whitespace().all(|word| {
        word.strip_prefix("type:")
            .map_or_else(|| hay.contains(word), |t| kind == t)
    })
}
