//! Layout is measured in terminal cells, using the whole filtered inventory.
use super::*;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

#[derive(Clone, PartialEq)]
pub(super) enum Style {
    Title,
    Muted,
    Normal,
    Selected,
    Rule,
}
pub(super) type Frame = Vec<(Style, String)>;
fn display_chars(s: &str) -> impl Iterator<Item = char> + '_ {
    s.chars().flat_map(|c| {
        let escape = c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}');
        std::iter::once(c)
            .filter(move |_| !escape)
            .chain(c.escape_default().filter(move |_| escape))
    })
}
pub(super) fn clean(s: &str) -> String {
    display_chars(s).collect()
}
pub(super) fn clip(s: &str, w: usize) -> String {
    if w == 0 {
        return String::new();
    }
    let mut out = String::new();
    let mut used = 0;
    for c in display_chars(s) {
        let width = c.width().unwrap_or(0);
        if used + width > w {
            while used >= w {
                let Some(last) = out.pop() else { break };
                used -= last.width().unwrap_or(0)
            }
            out.push('…');
            break;
        }
        used += width;
        out.push(c);
    }
    out
}
fn fit(s: &str, w: usize, right: bool) -> String {
    let t = clip(s, w);
    let pad = " ".repeat(w.saturating_sub(t.width()));
    if right {
        format!("{pad}{t}")
    } else {
        format!("{t}{pad}")
    }
}
pub(super) fn field(k: &str, v: &Value) -> String {
    format!("{}  {}", fit(k, 13, false), show(v))
}
use crate::records::{capacity_label as capacity, map_display_name, reference_count_label as refs};

fn pin_scan_issue(view: &Value) -> Option<&str> {
    view["sources"]["pin_directory"]["status"]
        .as_str()
        .filter(|s| matches!(*s, "partial" | "unavailable" | "invalid"))
}

// Keep paths readable end to end in the detail view, including a single long component.
fn wrapped(s: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    let mut used = 0;
    for ch in display_chars(s) {
        let cells = ch.width().unwrap_or(0);
        if used > 0 && used + cells > width {
            lines.push(std::mem::take(&mut line));
            used = 0;
        }
        line.push(ch);
        used += cells;
    }
    lines.push(line);
    lines
}

pub(super) fn detail(row: &Value, view: &Value, width: usize) -> Vec<String> {
    let m = &row["metadata"];
    let bytes = |k: &str, alt: &str| {
        m[k].as_u64()
            .or(m[alt].as_u64())
            .map(|n| format!("{n} B"))
            .unwrap_or_else(|| "Unknown".into())
    };
    let mut v = vec![
        "Selected map".into(),
        field("Map ID", &row["id"]),
        format!("{:<13}  {}", "Kernel name", name(row)),
        field("Type", &row["type"]),
        format!("{:<13}  {}", "Capacity", capacity(row)),
        String::new(),
        "Entry layout".into(),
        format!("{:<13}  {}", "Key size", bytes("bytes_key", "key_size")),
        format!(
            "{:<13}  {}",
            "Value size",
            bytes("bytes_value", "value_size")
        ),
        String::new(),
    ];
    if let Some(paths) = row["pin_paths"].as_array().filter(|p| !p.is_empty()) {
        v.push("Pin paths".into());
        for path in paths.iter().filter_map(Value::as_str) {
            // Keep the basename intact when the whole path spans multiple rows.
            if let Some((parent, basename)) = path.rsplit_once('/').filter(|(_, basename)| {
                clean(path).width() > width && clean(basename).width() <= width
            }) {
                v.extend(wrapped(&format!("{parent}/"), width));
                v.push(clean(basename));
            } else {
                v.extend(wrapped(path, width));
            }
        }
        v.push(String::new());
    }
    if let Some(status) = pin_scan_issue(view) {
        v.push(format!("Pin scan {status}"));
        if let Some(reason) = view["sources"]["pin_directory"]["reason"].as_str() {
            v.extend(wrapped(reason, width));
        }
        v.push(String::new());
    }
    v.push(format!("Referencing programs  {}", refs(row)));
    if let Some(ids) = row["ref_ids"].as_array() {
        for id in ids {
            let p = view["programs"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|p| p["id"] == *id);
            v.push(format!("#{}  {}", id, p.map(name).unwrap_or_default()))
        }
    }
    if row["ref_coverage"] != "complete" {
        v.push(format!("Coverage  {}", show(&row["ref_coverage"])))
    }
    v
}
// Keep each key with its action, even when the shortcut bar spans two rows.
fn inventory_shortcuts(app: &App, width: usize) -> Vec<String> {
    let mut keys = Vec::new();
    if width >= 36 {
        keys.push("↑↓ Select");
    }
    keys.push("Enter Inspect");
    if width >= 36 {
        keys.push("/ Find");
    }
    if width >= 80 {
        keys.push("z Sort");
    }
    keys.push("A Actions");
    if app.live && width >= 80 {
        keys.push("r Log map lifetimes");
    }
    if app.live {
        keys.push(if app.paused {
            "Space Resume"
        } else {
            "Space Pause"
        });
    }
    keys.push("? Help");
    if width >= 50 {
        keys.push("q Quit");
    }
    let mut lines = Vec::new();
    let mut line = String::new();
    let mut used = 0;
    for key in keys {
        // Both states reserve the same space to keep the map rows still on pause.
        let cells = if key == "Space Pause" {
            "Space Resume".width()
        } else {
            key.width()
        };
        if !line.is_empty() {
            if used + 2 + cells > width {
                lines.push(std::mem::take(&mut line));
                used = 0;
            } else {
                line.push_str("  ");
                used += 2;
            }
        }
        line.push_str(key);
        used += cells;
    }
    lines.push(line);
    lines
}
pub(super) fn inventory(app: &App, w: usize, h: usize) -> Frame {
    let split = w >= 100;
    let rows = app.rows();
    let budget = if split {
        w - (w / 3).clamp(32, 48) - 3
    } else {
        w
    };
    let head = |key: &str, label: &str| {
        if app.sort == key {
            let descending = app.reverse ^ matches!(key, "programs" | "capacity");
            format!("{label}{}", if descending { "↓" } else { "↑" })
        } else {
            label.into()
        }
    };
    let by_capacity = app.sort == "capacity";
    let metric_value = if by_capacity { capacity } else { refs };
    let metric_key = if by_capacity { "capacity" } else { "programs" };
    let metric_head = head(
        metric_key,
        if by_capacity {
            "Capacity"
        } else {
            "Referencing programs"
        },
    );
    let compact_head = head(
        metric_key,
        if by_capacity {
            "Capacity"
        } else {
            "Program refs"
        },
    );
    let has_pins = rows.iter().any(|r| records::map_uses_pin_name(r));
    let id_head = head("id", "ID");
    let name_head = head(
        "name",
        if has_pins {
            "Name / pin"
        } else {
            "Kernel name"
        },
    );
    let type_head = head("type", "Type");
    let mut idw = id_head.width().max(3);
    let mut names = name_head.width();
    let mut types = type_head.width();
    let mut metric = 0;
    for row in &rows {
        idw = idw.max(show(&row["id"]).width());
        names = names.max(map_display_name(row).width());
        types = types.max(show(&row["type"]).width());
        metric = metric.max(metric_value(row).width());
    }
    // ID and the chosen object's name have first claim on the available cells.
    // Give surplus space to real names; keep short names adjacent to the type.
    let available = budget.saturating_sub(2 + idw + 2);
    let name_min = names.min(15);
    let type_min = types.min(8);
    let full_metric = metric.max(metric_head.width());
    let (metric_head, metric_width) = if names + 2 + types + 2 + full_metric <= available {
        (metric_head, full_metric)
    } else {
        let width = metric.max(compact_head.width());
        let keep = if app.sort == metric_key {
            name_min + 2 + width <= available
        } else {
            names + 2 + type_min + 2 + width <= available
        };
        (compact_head, if keep { width } else { 0 })
    };
    let available = available.saturating_sub(if metric_width > 0 {
        metric_width + 2
    } else {
        0
    });
    let tw = if available >= name_min + 2 + type_min {
        types.min(available.saturating_sub(names + 2).max(type_min))
    } else {
        0
    };
    let nw = names.min(available.saturating_sub(if tw > 0 { tw + 2 } else { 0 }));
    let table = |id: &str, n: &str, t: &str, metric: &str, pointer: &str| {
        let mut line = format!("{pointer} {}  {}", fit(id, idw, true), fit(n, nw, false));
        if tw > 0 {
            line.push_str("  ");
            line.push_str(&fit(t, tw, false));
        }
        if metric_width > 0 {
            line.push_str("  ");
            line.push_str(&fit(metric, metric_width, true));
        }
        line
    };
    let header = table(&id_head, &name_head, &type_head, &metric_head, " ");
    let left = if split { header.width().min(budget) } else { w };
    let node = show(&app.inventory["window"]["node"]);
    let interval = format!("Refresh interval {}s", app.period.as_secs_f64());
    let live_mode = if interval.width() + "Live · ".width() <= w {
        format!("Live · {interval}")
    } else if interval.width() <= w {
        interval
    } else {
        format!("Refresh {}s", app.period.as_secs_f64())
    };
    let mode = if !app.live {
        "Saved inventory"
    } else if app.paused {
        "Refresh paused"
    } else {
        &live_mode
    };
    let reserved = if app.live {
        live_mode.width().max("Refresh paused".width())
    } else {
        mode.width()
    };
    let title = format!("Map inventory  /  {node}");
    let mut out = Vec::new();
    if title.width() + 2 + reserved <= w || w >= 70 {
        out.push((
            Style::Title,
            format!(
                "{}  {mode}",
                fit(&title, w.saturating_sub(mode.width() + 2), false)
            ),
        ));
    } else {
        out.push((Style::Title, title));
        out.push((Style::Title, mode.to_owned()));
    }
    let types = app.inventory["observed_by_type"]
        .as_object()
        .map(|t| t.len());
    let count = app.inventory["visible_maps"]
        .as_u64()
        .map(|x| x.to_string())
        .unwrap_or_else(|| "?".into());
    let coverage = &app.inventory["program_ref_coverage"];
    let cov = if coverage.is_null() {
        "Map reference coverage unknown".into()
    } else {
        let counts = format!(
            "{}/{}",
            show(&coverage["kernel_verified"]),
            show(&coverage["listed"])
        );
        let full = format!("Map references checked for {counts} programs");
        let compact = format!("Map references: {counts} programs");
        if full.width() <= w {
            full
        } else if compact.width() <= w {
            compact
        } else {
            format!("Map references\n{counts} programs")
        }
    };
    let mut summary = format!(
        "{count} maps · {} types{}{}",
        types.map(|v| v.to_string()).unwrap_or_else(|| "?".into()),
        if app.history { " · history" } else { "" },
        if app.query.is_empty() {
            String::new()
        } else {
            format!(" · filter {}", app.query)
        }
    );
    if let Some(status) = pin_scan_issue(&app.view) {
        summary = format!("Pin scan {status} · {summary}");
    }
    if summary.width() + 2 + cov.width() <= w || w >= 70 {
        out.push((
            Style::Muted,
            format!(
                "{}  {cov}",
                fit(&summary, w.saturating_sub(cov.width() + 2), false)
            ),
        ));
    } else {
        out.push((Style::Muted, summary));
        out.extend(cov.lines().map(|line| (Style::Muted, line.to_owned())));
    }
    out.push((Style::Rule, "─".repeat(w)));
    let idx = app.selected_index(&rows);
    let selected_row = rows.get(idx);
    let pane = if split {
        selected_row
            .map(|r| detail(r, &app.view, w - left - 3))
            .unwrap_or_else(|| vec!["Selected map".into()])
    } else {
        Vec::new()
    };
    let combine = |l: &str, r: &str| {
        if split {
            format!("{} │ {}", fit(l, left, false), clip(r, w - left - 3))
        } else {
            clip(l, left)
        }
    };
    out.push((
        Style::Title,
        combine(&header, pane.first().map(String::as_str).unwrap_or("")),
    ));
    let footer = inventory_shortcuts(app, w);
    let room = h.saturating_sub(out.len() + 2 + footer.len());
    let top = idx.saturating_sub(room.saturating_sub(1));
    for i in 0..room {
        let pos = top + i;
        let selected = pos == idx && pos < rows.len();
        let l = rows
            .get(pos)
            .map(|r| {
                table(
                    &show(&r["id"]),
                    &map_display_name(r),
                    &show(&r["type"]),
                    &metric_value(r),
                    if selected { "›" } else { " " },
                )
            })
            .unwrap_or_else(|| {
                if i == 0 {
                    if app.inventory["maps_status"] == "ok" {
                        "No matching maps".into()
                    } else {
                        "Map inventory unavailable".into()
                    }
                } else {
                    String::new()
                }
            });
        out.push((
            if selected {
                Style::Selected
            } else {
                Style::Normal
            },
            combine(&l, pane.get(i + 1).map(String::as_str).unwrap_or("")),
        ));
    }
    let status = if app.message.is_empty() && metric_width == 0 && app.sort == metric_key {
        selected_row.map_or(metric_head.clone(), |r| {
            format!("{metric_head}  {}", metric_value(r))
        })
    } else {
        app.message.clone()
    };
    out.push((Style::Muted, status));
    out.push((Style::Rule, "─".repeat(w)));
    out.extend(footer.into_iter().map(|line| (Style::Title, line)));
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    fn inventory_app(rows: Value) -> App {
        let mut app = App::new(&Args::default()).unwrap();
        app.inventory = json!({"rows": rows, "maps_status": "ok"});
        app.live = false;
        app.select(0);
        app
    }
    fn list_line(frame: &Frame, row: usize) -> &str {
        let header = frame
            .iter()
            .position(|(style, _)| style == &Style::Rule)
            .unwrap()
            + 1;
        frame[header + row].1.split(" │ ").next().unwrap()
    }
    #[test]
    fn cell_width_and_controls() {
        assert_eq!(clip("地图abc", 4), "地…");
        assert!(clip("\x1b[2J", 30).starts_with("\\u"));
        assert_eq!(fit("a", 3, true), "  a");
    }
    #[test]
    fn inventory_keeps_the_identity_and_explains_program_counts() {
        let mut app = inventory_app(json!([
            {"id": 30, "key":"host:30", "name":"cilium_ratelimi", "type":"hash", "refs":0, "max_entries":64},
            {"id": 36, "key":"host:36", "name":"cilium_ratelimi", "type":"lru_hash", "ref_ids":[6,9], "max_entries":8192},
            {"id": 40, "key":"host:40", "name":"", "type":"ringbuf", "refs":null, "max_entries":4096}
        ]));
        let wide = inventory(&app, 114, 28);
        assert!(list_line(&wide, 0).contains("Kernel name"));
        assert!(list_line(&wide, 0).contains("Referencing programs"));
        assert!(!list_line(&wide, 0).contains("Capacity"));
        assert!(list_line(&wide, 1).contains("30  cilium_ratelimi  hash"));
        assert!(list_line(&wide, 1).trim_end().ends_with('0'));
        assert!(list_line(&wide, 2).trim_end().ends_with("≥2"));
        assert!(list_line(&wide, 3).trim_end().ends_with('?'));
        let narrow = inventory(&app, 36, 24);
        assert!(!list_line(&narrow, 0).contains("refs"));
        assert!(list_line(&narrow, 2).contains("36  cilium_ratelimi  lru_hash"));
        assert!(list_line(&narrow, 3).contains("(unnamed)"));
        app.sort = "capacity".into();
        let sorted = inventory(&app, 36, 24);
        assert!(list_line(&sorted, 0).contains("Capacity↓"));
        assert!(list_line(&sorted, 3).trim_end().ends_with("4096 B"));
        let tiny = inventory(&app, 20, 24);
        assert!(tiny
            .iter()
            .any(|(_, line)| clip(line, 20) == "Capacity↓  64 keys"));
    }
    #[test]
    fn refresh_status_and_shortcuts_stay_visible_without_moving_the_selection() {
        let mut app = inventory_app(
            json!([{"id":22, "name":"socket_counts", "type":"hash", "key":"host:22"}]),
        );
        app.inventory["window"]["node"] = json!("mapmon-phobos");
        app.inventory["program_ref_coverage"] = json!({"kernel_verified":21,"listed":22});
        for width in 20..=140 {
            let height = if width < 36 { 24 } else { 12 };
            app.live = true;
            app.paused = false;
            let running = inventory(&app, width, height);
            app.paused = true;
            let paused = inventory(&app, width, height);
            app.live = false;
            let saved = inventory(&app, width, height);
            let selected = |frame: &Frame| {
                frame
                    .iter()
                    .position(|(style, _)| style == &Style::Selected)
                    .unwrap()
            };
            assert_eq!(selected(&running), selected(&paused), "width {width}");
            assert!(running
                .iter()
                .any(|(_, s)| clip(s, width).contains("Refresh interval 3s")));
            assert!(paused
                .iter()
                .any(|(_, s)| clip(s, width).contains("Refresh paused")));
            assert!(saved
                .iter()
                .any(|(_, s)| clip(s, width).contains("Saved inventory")));
            assert!(running
                .iter()
                .any(|(_, s)| clip(s, width).contains("21/22")));
            for (frame, action) in [
                (&running, Some("Space Pause")),
                (&paused, Some("Space Resume")),
                (&saved, None),
            ] {
                assert_eq!(frame.len(), height, "width {width}");
                let last_rule = frame
                    .iter()
                    .rposition(|(style, _)| style == &Style::Rule)
                    .unwrap();
                let footer = &frame[last_rule + 1..];
                assert!(footer.iter().all(|(_, s)| s.width() <= width));
                for label in ["Enter Inspect", "? Help"] {
                    assert!(footer.iter().any(|(_, s)| s.contains(label)));
                }
                if let Some(label) = action {
                    assert!(footer.iter().any(|(_, s)| s.contains(label)));
                } else {
                    assert!(!footer
                        .iter()
                        .any(|(_, s)| s.contains("Space") || s.contains("Log map lifetimes")));
                }
            }
        }
    }
    #[test]
    fn long_pin_names_use_available_cells_and_paths_remain_readable() {
        let alias = "lesson_shared_prefix_routing_table";
        let path = format!("/sys/fs/bpf/project/{alias}");
        let mut app = inventory_app(json!([
            {"id":12, "key":"host:12", "name":"lesson_shared_p", "type":"array_of_maps", "pin_paths":[path], "refs":2}
        ]));
        let wide = inventory(&app, 114, 28);
        assert!(list_line(&wide, 0).contains("Name / pin"));
        assert!(list_line(&wide, 1).contains(alias));
        let narrow = inventory(&app, 36, 24);
        assert!(list_line(&narrow, 1).contains('…'));
        assert!(!list_line(&narrow, 1).contains('\n'));
        app.view["sources"]["pin_directory"] =
            json!({"status":"partial", "reason":"One directory could not be read"});
        let partial = inventory(&app, 36, 24);
        assert!(partial
            .iter()
            .any(|(_, line)| line.starts_with("Pin scan partial")));
        let row = app.row().unwrap();
        let lines = detail(row, &app.view, 22);
        assert!(lines.iter().any(|line| line.contains("lesson_shared_p")));
        let paths_start = lines.iter().position(|v| v == "Pin paths").unwrap() + 1;
        let paths = &lines[paths_start..];
        let end = paths.iter().position(String::is_empty).unwrap();
        assert!(paths[..end].iter().all(|v| v.width() <= 22));
        assert_eq!(paths[..end].concat(), path);
        assert!(lines.iter().any(|line| line == "Pin scan partial"));
    }
}
