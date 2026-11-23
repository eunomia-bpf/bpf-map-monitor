//! Evidence readers shared by the command line, terminal and live collectors.
mod comparison;
mod events;
mod html;
mod input;
mod inventory;
mod native;
mod pins;
pub use inventory::{capacity_label, order as order_inventory, reference_count_label};
pub(crate) use pins::absolute as valid_pin_path;
pub use pins::{
    display_name as map_display_name, matches as map_matches, uses_pin_name as map_uses_pin_name,
};
mod observation;
mod replay;
use crate::args::Args;
use anyhow::{bail, ensure, Context, Result};
use input::*;
use inventory::{display, Sample, Session};
use serde_json::{json, Value};
use std::{
    io::{self, Write},
    path::Path,
};

pub fn inventory_from_value(envelope: &Value) -> Result<Value> {
    let mut s = Session::default();
    s.add(envelope, "Live sample")?;
    s.inventory(false)
}
pub fn capture_summary(envelope: &Value) -> Result<(Value, bool)> {
    let s = Sample::new(envelope, "Live sample")?;
    let usable = s.usable();
    Ok((s.view, usable))
}
#[cfg(target_os = "linux")]
pub fn program_relations(a: &Args, envelope: &Value, mid: u32) -> Result<i32> {
    let sample = Sample::new(envelope, "Live sample")?;
    let (data, status) = comparison::relations(&sample, Some(mid.into()), None)?;
    print_report(a, &data)?;
    Ok(status)
}
pub fn render_inventory(a: &Args, envelope: &Value) -> Result<i32> {
    let mut s = Session::default();
    s.add(envelope, "Live sample")?;
    show_list(a, &s)
}
fn show_list(a: &Args, s: &Session) -> Result<i32> {
    let list = a.route == ["list"];
    let history = !list && (a.flag("include_history") || s.includes_history());
    let mut data = s.inventory(history || (!list && as_json(a)))?;
    if let Some(sort) = a.get("sort") {
        inventory::order(&mut data, sort, a.flag("reverse"))
    } else if a.flag("reverse") {
        inventory::order(&mut data, "id", true)
    }
    let query = a
        .get("name")
        .filter(|s| !s.is_empty())
        .unwrap_or(if list { "" } else { s.filter() })
        .to_lowercase();
    let kind = a.get("map_type").map(str::to_lowercase);
    data["rows"].as_array_mut().unwrap().retain(|row| {
        let t = display(&row["type"]).to_lowercase();
        kind.as_ref().is_none_or(|k| k == &t) && map_matches(row, &query, !list)
    });
    if !list {
        data.as_object_mut().unwrap().remove("observed_by_type");
    }
    if history && !as_json(a) {
        for line in inventory_lines(&data, true) {
            writeln!(io::stdout().lock(), "{}", safe(&line))?
        }
    } else {
        print_report(a, &data)?
    }
    Ok(
        if list
            || data["inventory_backend"] == "libbpf"
            || s.current()?.view["sources"].get("pin_directory").is_some()
        {
            i32::from(!s.current()?.usable())
        } else {
            i32::from(data["maps_status"] != "ok")
        },
    )
}
fn as_json(a: &Args) -> bool {
    a.flag("json") || a.flag("as_json") || matches!(a.get("format"), Some("json" | "jsonl"))
}
pub fn summarize(a: &Args, rows: &[Value]) -> Result<(Value, i32)> {
    replay::report(a, rows)
}
pub fn print_report(a: &Args, data: &Value) -> Result<()> {
    if as_json(a) || a.route == ["maps", "source"] {
        if a.get("format") == Some("jsonl") {
            writeln!(io::stdout().lock(), "{}", serde_json::to_string(data)?)?
        } else {
            writeln!(
                io::stdout().lock(),
                "{}",
                serde_json::to_string_pretty(data)?
            )?
        }
    } else {
        for line in lines(data) {
            writeln!(io::stdout().lock(), "{}", safe(&line))?
        }
    }
    Ok(())
}
fn unsafe_control(c: char) -> bool {
    c.is_control()
        || matches!(c,'\u{00ad}'|'\u{061c}'|'\u{180e}'|'\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}')
}
fn escape_controls(s: &str, multiline: bool) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if unsafe_control(c) && !(multiline && matches!(c, '\n' | '\t')) {
            out.extend(c.escape_default())
        } else {
            out.push(c)
        }
    }
    out
}
fn safe(s: &str) -> String {
    escape_controls(s, false)
}
fn safe_multiline(s: &str) -> String {
    escape_controls(s, true)
}
fn inventory_lines(v: &Value, history: bool) -> Vec<String> {
    let mut lines = vec![
        format!(
            "{}   {}",
            display(&v["window"]["node"]),
            display(&v["window"]["started_at"])
        ),
        format!(
            "Visible maps  {}    Program listing  {}",
            display(&v["visible_maps"]),
            display(&v["programs_status"])
        ),
    ];
    if let Some(counts) = v["observed_by_type"].as_object().filter(|m| !m.is_empty()) {
        lines.push(format!(
            "Observed by type   {}",
            counts
                .iter()
                .map(|(k, n)| format!("{k} {n}"))
                .collect::<Vec<_>>()
                .join(", ")
        ))
    }
    if let Some(n) = v["program_ref_coverage"]["listed"].as_u64() {
        lines.push(format!(
            "Direct references checked   {}/{} programs",
            display(&v["program_ref_coverage"]["kernel_verified"]),
            n
        ))
    }
    let rows = v["rows"].as_array().into_iter().flatten();
    let pins = rows.clone().any(map_uses_pin_name);
    let name_header = if pins { "Name / pin" } else { "Kernel name" };
    let with_capacity = v["sort"]["field"] == "capacity";
    let heading = if with_capacity {
        "Capacity"
    } else {
        "Referencing programs"
    };
    let id_width = rows
        .clone()
        .map(|r| display(&r["id"]).len())
        .max()
        .unwrap_or(0)
        .max(2);
    let names: Vec<_> = rows.clone().map(|r| safe(&map_display_name(r))).collect();
    let types: Vec<_> = rows.clone().map(|r| safe(&display(&r["type"]))).collect();
    let cell_width = |column: &[String], header: &str| {
        use unicode_width::UnicodeWidthStr;
        column
            .iter()
            .map(|s| s.width())
            .max()
            .unwrap_or(0)
            .max(header.width())
    };
    let name_width = cell_width(&names, name_header);
    let type_width = cell_width(&types, "Type");
    let metric_label = if with_capacity {
        capacity_label
    } else {
        reference_count_label
    };
    let metric_width = rows
        .clone()
        .map(|r| metric_label(r).chars().count())
        .max()
        .unwrap_or(0)
        .max(heading.len());
    let table_row = |id: &str, name: &str, kind: &str, metric: &str| {
        use unicode_width::UnicodeWidthStr;
        format!(
            "{id:>id_width$}  {name}{}  {kind}{}  {metric:>width$}",
            " ".repeat(name_width - name.width()),
            " ".repeat(type_width - kind.width()),
            width = metric_width
        )
    };
    let mut header = table_row("ID", name_header, "Type", heading);
    if history {
        header.push_str("   Sample change");
    }
    lines.push(header);
    for ((r, name), kind) in rows.zip(names).zip(types) {
        let metric = metric_label(r);
        let mut entry = table_row(&display(&r["id"]), &name, &kind, &metric);
        if history {
            let changes = r["changes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|s| !matches!(*s, "baseline" | "unchanged" | "no observed change"))
                .collect::<Vec<_>>()
                .join(", ");
            entry += &format!("   {changes}")
        }
        lines.push(entry);
    }
    for issue in v["issues"].as_array().into_iter().flatten() {
        lines.push(display(issue))
    }
    lines
}
pub fn lines(v: &Value) -> Vec<String> {
    if v.get("maps_status").is_some() {
        return inventory_lines(v, false);
    }
    if let Some(lines) = crate::native::detail_lines(v) {
        return lines;
    }
    if let Some(lines) = comparison::lines(v) {
        return lines;
    }
    replay::lines(v)
}
pub fn run(a: &Args) -> Result<i32> {
    if a.route.first().map(String::as_str) == Some("diff")
        && a.route.get(1).is_some_and(|s| s != "value")
        || a.route == ["maps", "compare"]
    {
        return comparison::run(a);
    }
    let mut files = a.many("files").to_vec();
    if files.is_empty() {
        if let Some(p) = a.get("file") {
            files.push(p.to_owned())
        }
    }
    if a.route == ["maps", "sources"] {
        let descriptions = input::json(include_bytes!("records/source-descriptions.json"))?;
        let sources: Vec<_> = [
            "inventory",
            "key-samples",
            "occupancy",
            "lifecycle",
            "userspace",
            "hash-endpoints",
            "slot-publications",
        ]
        .into_iter()
        .map(|k| &descriptions[k])
        .collect();
        if as_json(a) {
            print_report(a, &json!({"sources":sources}))?
        } else {
            for s in sources {
                writeln!(
                    io::stdout().lock(),
                    "{}   {}",
                    display(&s["title"]),
                    display(&s["unit"])
                )?;
                for k in ["observes", "misses"] {
                    for desc in objects(&s[k])? {
                        writeln!(io::stdout().lock(), "  {}", display(desc))?
                    }
                }
            }
        }
        return Ok(0);
    }
    if files.is_empty() && a.route == ["maps", "explore"] {
        return comparison::export_session(a, &Session::default());
    }
    ensure!(!files.is_empty(), "select a saved file");
    ensure!(files.len() <= 128, "a session accepts up to 128 files");
    ensure!(
        a.get("backend").is_none(),
        "--backend selects a live inventory source"
    );
    let mut s = Session::default();
    let mut bytes = 0;
    let mut contexts = vec![];
    for path in &files {
        let p = Path::new(path);
        let raw = read(p, MAX_BYTES)?;
        bytes += raw.len();
        ensure!(
            bytes <= MAX_BYTES,
            "selected files exceed the session size limit"
        );
        let label = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if let Ok(v) = input::json(&raw) {
            if matches!(
                v["schema"].as_str(),
                Some("bpf-map-monitor/program-context/v1" | "bpf-map-monitor/related-evidence/v1")
            ) {
                ensure!(raw.len() <= 2 * MIB, "context exceeds size limit");
                contexts.push(v);
                continue;
            }
            if v.get("observation").is_some() || v["schema"] == inventory::SESSION {
                ensure!(
                    raw.len() <= 14 * MIB || v["schema"] == inventory::SESSION,
                    "observation exceeds 14 MiB"
                );
                ensure!(
                    v["schema"] != inventory::SESSION || files.len() == 1,
                    "open the saved session on its own"
                );
                s.add(&v, label)?;
                continue;
            }
        }
        ensure!(files.len() == 1, "select one saved recording");
        ensure!(
            a.route != ["list"],
            "list needs an inventory or session. Use report FILE to read this recording."
        );
        let rows = replay::parse(&raw)?;
        let (data, status) = summarize(a, &rows)?;
        if a.get("format") == Some("jsonl") && a.route == ["stats", "counter"] {
            writeln!(io::stdout().lock(), "{}", data["ready"])?;
            for r in objects(&data["intervals"])? {
                writeln!(io::stdout().lock(), "{r}")?
            }
            writeln!(io::stdout().lock(), "{}", data["summary"])?;
        } else if a.get("format") == Some("jsonl")
            && matches!(
                a.route.first().map(String::as_str),
                Some("stats" | "trace" | "watch")
            )
        {
            for row in rows {
                writeln!(io::stdout().lock(), "{row}")?
            }
        } else {
            print_report(a, &data)?
        }
        return Ok(status);
    }
    for c in contexts {
        let sample = s
            .samples
            .iter_mut()
            .find(|s| s.view["id"] == c["observation_id"])
            .context("open the observation associated with this evidence file")?;
        html::context(sample, &c)?;
        if !sample.contexts.contains(&c) {
            sample.contexts.push(c)
        }
    }
    if a.route == ["maps", "explore"] {
        return comparison::export_session(a, &s);
    }
    if a.route == ["list"] || a.route == ["report"] || a.route == ["maps", "monitor"] {
        ensure!(
            !a.flag("failures"),
            "--failures selects negative returns in a saved map operation window"
        );
        ensure!(
            a.get("pin").is_none() && a.get("save").is_none(),
            "pin or save applies to a live sample"
        );
        return show_list(a, &s);
    }
    let sample = s.current()?;
    let mid = a.get("map").map(str::parse::<u64>).transpose()?;
    if a.route == ["relations"] {
        ensure!(
            a.get("pid").is_none() && a.get("kind") != Some("process"),
            "process relationships require a saved map FD scan"
        );
        let (v, status) = comparison::relations(sample, mid, a.get("pin"))?;
        print_report(a, &v)?;
        return Ok(status);
    }
    if a.route.first().map(String::as_str) == Some("maps") {
        return comparison::legacy(a, sample);
    }
    bail!(
        "selected file is a map inventory; {} needs a different recording",
        a.route.join(" ")
    )
}

pub fn load_value(path: &Path) -> Result<Value> {
    input::json(&read(path, MAX_BYTES)?)
}
pub fn terminal_inventory(
    envelope_or_session: &Value,
    history: bool,
    sort: &str,
    reverse: bool,
) -> Result<(Value, Value)> {
    let mut session = Session::default();
    session.add(envelope_or_session, "Live sample")?;
    let mut report = session.inventory(history)?;
    inventory::order(&mut report, sort, reverse);
    Ok((report, session.into_current_view()?))
}
pub fn file_report(path: &Path) -> Result<(Value, i32)> {
    let mut args = Args::default();
    args.route.push("report".into());
    let raw = read(path, MAX_BYTES)?;
    if let Ok(v) = input::json(&raw) {
        if v.get("observation").is_some() || v["schema"] == inventory::SESSION {
            let mut session = Session::default();
            session.add(
                &v,
                path.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default(),
            )?;
            let mut data = session.inventory(true)?;
            data.as_object_mut().unwrap().remove("observed_by_type");
            let s = session.current()?;
            let status = i32::from(
                if data["inventory_backend"] == "libbpf"
                    || s.view["sources"].get("pin_directory").is_some()
                {
                    !s.usable()
                } else {
                    s.status("maps") != "ok"
                },
            );
            return Ok((data, status));
        }
    }
    summarize(&args, &replay::parse(&raw)?)
}

#[cfg(test)]
mod tests;
