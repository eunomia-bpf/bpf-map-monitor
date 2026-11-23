use super::*;
use crossterm::event::KeyCode::*;
pub(super) struct Action {
    pub title: &'static str,
    id: &'static str,
}
pub(super) fn menu(a: &App) -> Vec<Action> {
    let mut items = vec![];
    let mut add = |id, title| items.push(Action { id, title });
    if let Some(row) = a.row() {
        add("inspect", "Inspect map details");
        add("history", "Map sample history");
        if a.live && a.window.is_none() && row["observed"] == true {
            let t = row["type"].as_str().unwrap_or("");
            if matches!(
                t,
                "array"
                    | "prog_array"
                    | "array_of_maps"
                    | "percpu_array"
                    | "hash"
                    | "percpu_hash"
                    | "lru_hash"
                    | "lru_percpu_hash"
                    | "hash_of_maps"
            ) {
                add("read", "Read a key or slot");
                add("watch", "Watch a key or slot");
                add("value", "Compare two reads");
                if !matches!(t, "prog_array" | "hash_of_maps" | "array_of_maps") {
                    add("counter", "Measure application counter");
                }
                if t.contains("hash") {
                    add("keys", "Browse keys");
                }
            }
            add("access", "Check access policy");
            add("holders", "Find FD holders");
            add("trace", "Trace userspace operations");
            add("operations", "Count map operations");
            if matches!(
                t,
                "hash" | "percpu_hash" | "lru_hash" | "lru_percpu_hash" | "ringbuf"
            ) {
                add("occupancy", "Measure map occupancy");
            }
            if t == "cpumap" {
                add("drops", "Count CPU queue drops");
            }
            if t == "array_of_maps" {
                add("replacements", "Trace slot publications");
            }
        }
    }
    if a.live {
        add("global", "Record map creation and release on this host");
        add("pid", "Find maps by PID");
        add("pin", "Open pinned map");
        add("pin_dir", "Find map names in a pin directory");
        add(
            "pause",
            if a.paused {
                "Resume inventory refresh"
            } else {
                "Pause inventory refresh"
            },
        );
    }
    if !a.items.is_empty() {
        add("types", "Browse map types");
        add("sort", "Sort inventory");
        add("window", "Choose inventory sample");
        add("all", "Show or hide historical maps");
        add("follow", "Follow latest sample");
        add("save", "Save inventory");
        add("source", "Inspect original evidence");
        add("diff", "Compare inventories");
        add("bindings", "Compare pinned map bindings");
    }
    if !a.jobs.is_empty() {
        add("jobs", "Open previous measurement");
    }
    add("open", "Open saved file");
    add("guide", "Compare observation sources");
    items
}
pub(super) fn record_menu(a: &App) -> Vec<Action> {
    menu(a)
        .into_iter()
        .filter(|act| matches!(act.id, "trace" | "operations" | "replacements"))
        .collect()
}
fn job(a: &mut App, title: &str, argv: Vec<String>, record: bool) -> Result<()> {
    Args::parse(std::iter::once("bpf-map-monitor".to_owned()).chain(argv.iter().cloned()))?;
    ensure!(
        a.jobs.iter().filter(|j| j.status.is_none()).count() < 8,
        "Eight measurements are active. Stop one before starting another."
    );
    let held = if argv.iter().any(|s| s == "--map") {
        Some(hold_selection(a)?)
    } else {
        None
    };
    let j = jobs::Job::launch(title, argv, record, held)?;
    a.jobs.push(j);
    a.push(Page::Job(a.jobs.len() - 1));
    a.doc = vec!["Starting…".into()];
    a.objects.clear();
    a.last_job_draw = Instant::now();
    Ok(())
}
#[cfg(target_os = "linux")]
fn hold_selection(a: &App) -> Result<std::os::fd::OwnedFd> {
    let row = a.row().context("Select a current map.")?;
    ensure!(
        a.live && a.window.is_none() && row["observed"] == true && a.view["scope_verified"] == true,
        "Select a map from a verified live inventory."
    );
    for (field, path) in [
        ("machine_id", "/etc/machine-id"),
        ("boot_id", "/proc/sys/kernel/random/boot_id"),
    ] {
        ensure!(
            a.view[field].as_str() == Some(std::fs::read_to_string(path)?.trim()),
            "The selected map belongs to a different system or boot."
        );
    }
    let ns = std::fs::read_link("/proc/self/ns/mnt")?;
    ensure!(
        a.view["mount_namespace"].as_str() == ns.to_str(),
        "The mount namespace has changed."
    );
    let mid = row["id"]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .context("Invalid map ID.")?;
    let pin = if a.view["pinned_map"]["id"] == mid {
        a.view["pin_path"].as_str()
    } else {
        None
    };
    let (fd, now) = crate::native::open_map(Some(mid), pin)?;
    let old = &row["metadata"];
    for (key, alias) in [
        ("type", "type"),
        ("bytes_key", "key_size"),
        ("bytes_value", "value_size"),
        ("max_entries", "max_entries"),
    ] {
        ensure!(
            old.get(key)
                .or_else(|| old.get(alias))
                .is_some_and(|v| Some(v) == now.get(key)),
            "The selected map's {key} cannot be confirmed. Refresh the inventory."
        );
    }
    Ok(fd)
}
#[cfg(not(target_os = "linux"))]
fn hold_selection(_: &App) -> Result<std::os::fd::OwnedFd> {
    anyhow::bail!("Live map inspection requires Linux.")
}
fn words(s: &str) -> Vec<String> {
    s.split_ascii_whitespace().map(str::to_owned).collect()
}
fn run_action(a: &mut App, t: &mut Terminal, id: &str) -> Result<()> {
    let title = menu(a)
        .into_iter()
        .find(|v| v.id == id)
        .map(|v| v.title)
        .unwrap_or("Map inventory");
    macro_rules! ask {
        ($label:expr,$start:expr) => {
            match t.prompt(title, $label, $start)? {
                Some(s) => s,
                None => return Ok(()),
            }
        };
    }
    macro_rules! pair {
        ($v:expr,$k:expr,$s:expr) => {{
            $v.extend([$k.to_owned(), $s.to_owned()]);
        }};
    }
    match id {
        "inspect" => a.push(Page::Detail),
        "sort" => a.push(Page::Sort),
        "types" => a.push(Page::Types),
        "window" => a.push(Page::Windows),
        "open" => {
            let p = ask!("Recording or inventory file", "");
            if !p.is_empty() {
                a.open(Path::new(&p))?;
            }
        }
        "history" => {
            let key = a.row().context("Select a map.")?["key"].clone();
            let mut lines = vec![];
            for v in &a.items {
                let (inv, _) = records::terminal_inventory(&v["envelope"], false, "id", false)?;
                let found = inv["rows"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|r| r["key"] == key);
                lines.push(format!(
                    "{}   {}",
                    show(&inv["window"]["started_at"]),
                    found
                        .map(name)
                        .unwrap_or_else(|| if inv["maps_status"] == "ok" {
                            "Not listed".into()
                        } else {
                            "Unknown".into()
                        })
                ));
            }
            a.document(title, lines, vec![]);
        }
        "all" => {
            a.history = !a.history;
            a.refresh()?;
        }
        "follow" => {
            a.window = None;
            a.refresh()?;
        }
        "pause" if a.live => {
            a.paused = !a.paused;
            if !a.paused {
                a.next = Instant::now();
            }
        }
        "source" => {
            let mut l = pretty(&a.view["sources"]);
            if let Some(item) = a.items.iter().find(|x| x["envelope"]["id"] == a.view["id"]) {
                for context in item["contexts"].as_array().into_iter().flatten() {
                    l.push("Attached evidence".into());
                    l.extend(pretty(context));
                }
            }
            a.document(title, l, vec![]);
        }
        "guide" => {
            let v: Value =
                serde_json::from_str(include_str!("../records/source-descriptions.json"))?;
            let mut lines = vec![];
            for source in v.as_object().into_iter().flatten().map(|(_, x)| x) {
                lines.push(show(&source["title"]));
                for (k, label) in [("observes", "Observes"), ("misses", "Misses")] {
                    for fact in source[k].as_array().into_iter().flatten() {
                        lines.push(format!("  {label}  {}", show(fact)));
                    }
                }
                lines.push(show(&source["delivery"]));
                lines.push(String::new());
            }
            a.document(title, lines, vec![]);
        }
        "save" => {
            let p = ask!("New session file", "");
            if !p.is_empty() {
                crate::storage::save_json(Path::new(&p), &a.session())?;
                a.message = format!("Saved {p}");
            }
        }
        "pin_dir" => {
            if let Some(path) = t.prompt(
                title,
                "bpffs directory (blank to stop)",
                a.pin_dir.as_deref().unwrap_or("/sys/fs/bpf"),
            )? {
                ensure!(
                    path.is_empty() || records::valid_pin_path(&path),
                    "Enter an absolute directory without . or .. components."
                );
                a.pin_dir = (!path.is_empty()).then_some(path);
                a.next = Instant::now();
                a.message = if a.paused {
                    "Pin settings saved · resume sampling to apply"
                } else {
                    "Pin settings apply to the next inventory"
                }
                .into();
            }
        }
        "pin" => {
            let p = ask!("Absolute bpffs path", "");
            ensure!(Path::new(&p).is_absolute(), "Choose an absolute pin path.");
            let env = crate::native::capture(Some(&p), a.backend.as_deref(), a.pin_dir.as_deref())?;
            let (_, view) = records::terminal_inventory(&env, false, "id", false)?;
            let mid = view["pinned_map"]["id"]
                .as_u64()
                .context("Could not read the pinned map.")?;
            a.pin = Some(p);
            a.window = None;
            a.query.clear();
            a.add(json!({"label":"pin","contexts":[],"envelope":env}))?;
            a.selected = a
                .rows()
                .iter()
                .find(|v| v["id"] == mid)
                .and_then(|r| r["key"].as_str())
                .map(str::to_owned);
        }
        "jobs" => {
            let options = a
                .jobs
                .iter()
                .enumerate()
                .map(|(i, j)| format!("{}  {}", i + 1, j.title))
                .collect::<Vec<_>>()
                .join("   ");
            let n = ask!(&options, &a.jobs.len().to_string()).parse::<usize>()?;
            ensure!(
                (1..=a.jobs.len()).contains(&n),
                "Choose an available window."
            );
            a.push(Page::Job(n - 1));
            (a.doc, a.objects) = a.jobs[n - 1].window()?;
        }
        "diff" | "bindings" => {
            ensure!(
                a.items.len() >= 2,
                "Retain two inventory samples to compare them."
            );
            let labels = a
                .items
                .iter()
                .enumerate()
                .map(|(i, x)| {
                    format!(
                        "{} {}",
                        i + 1,
                        show(&x["envelope"]["observation"]["started_at"])
                    )
                })
                .collect::<Vec<_>>()
                .join("   ");
            let i = ask!(
                &format!("Earlier sample · {labels}"),
                &(a.items.len() - 1).to_string()
            )
            .parse::<usize>()?;
            let j = ask!("Later sample number", &a.items.len().to_string()).parse::<usize>()?;
            ensure!(
                i > 0 && i < j && j <= a.items.len(),
                "Choose two distinct samples in order."
            );
            let tmp = tempfile::tempdir()?;
            let base = tmp.path().canonicalize()?;
            let (l, r) = (base.join("before.json"), base.join("after.json"));
            crate::storage::save_json(&l, &a.items[i - 1]["envelope"])?;
            crate::storage::save_json(&r, &a.items[j - 1]["envelope"])?;
            let mut argv = words(if id == "diff" {
                "diff inventory"
            } else {
                "diff bindings"
            });
            argv.extend([
                l.to_string_lossy().into_owned(),
                r.to_string_lossy().into_owned(),
            ]);
            if id == "bindings" {
                pair!(argv, "--pin", ask!("Absolute pin path", ""));
                for (flag, label) in [
                    ("--before-program", "Earlier program ID (blank to skip)"),
                    ("--after-program", "Later program ID (blank to skip)"),
                ] {
                    let s = ask!(label, "");
                    if !s.is_empty() {
                        pair!(argv, flag, s);
                    }
                }
            }
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(argv)
                .output()?;
            let mut s = String::from_utf8_lossy(&output.stdout).into_owned();
            s.push_str(&String::from_utf8_lossy(&output.stderr));
            a.document(title, s.lines().map(str::to_owned).collect(), vec![]);
        }
        "global" | "pid" | "read" | "watch" | "value" | "counter" | "keys" | "access"
        | "holders" | "trace" | "operations" | "occupancy" | "drops" | "replacements" => {
            ensure!(
                menu(a).iter().any(|v| v.id == id),
                "This operation requires a current map of a supported type."
            );
            let mut argv = words(match id {
                "global" => "trace lifecycle",
                "pid" | "holders" => "relations",
                "read" => "read",
                "watch" => "watch",
                "value" => "diff value",
                "counter" => "stats counter",
                "keys" => "keys",
                "access" => "access",
                "trace" => "trace operations",
                "operations" => "stats operations",
                "occupancy" => "stats occupancy",
                "drops" => "stats drops",
                "replacements" => "trace replacements",
                _ => unreachable!(),
            });
            let timed = matches!(
                id,
                "global"
                    | "watch"
                    | "counter"
                    | "trace"
                    | "operations"
                    | "occupancy"
                    | "drops"
                    | "replacements"
            );
            if id == "pid" {
                pair!(argv, "--pid", ask!("Process ID", ""));
            } else if id != "global" {
                let row = a.row().context("Select a map.")?;
                pair!(argv, "--map", show(&row["id"]));
                if matches!(id, "read" | "watch" | "value" | "counter" | "replacements") {
                    if matches!(
                        row["type"].as_str(),
                        Some("array" | "prog_array" | "array_of_maps" | "percpu_array")
                    ) {
                        pair!(argv, "--index", ask!("Decimal array index", "0"));
                    } else {
                        pair!(argv, "--key-hex", ask!("Complete key in hexadecimal", ""));
                    }
                }
                if id == "holders" {
                    pair!(argv, "--kind", "process");
                }
                if id == "counter" {
                    pair!(
                        argv,
                        "--as",
                        ask!("Field encoding (u8, u16le/be, u32le/be, u64le/be)", "u64le")
                    );
                    pair!(argv, "--unit", ask!("Application unit", ""));
                    let off = ask!("Byte offset (blank for entire value)", "");
                    if !off.is_empty() {
                        pair!(argv, "--offset", off);
                    }
                }
                if id == "operations" {
                    let source = if row["type"] == "hash" {
                        ask!("Source: syscalls or hash-endpoints", "syscalls")
                    } else {
                        "syscalls".into()
                    };
                    pair!(argv, "--source", source);
                    let b = ask!("Time bucket (blank for entire window)", "");
                    if !b.is_empty() {
                        pair!(argv, "--bucket", b);
                    }
                }
                if id == "trace" {
                    pair!(
                        argv,
                        "--key-bytes",
                        ask!("Leading key bytes to retain (0–16)", "0")
                    );
                }
                if matches!(id, "value" | "watch" | "counter" | "drops" | "occupancy") {
                    pair!(argv, "--interval", ask!("Time between reads", "1s"));
                }
            }
            if timed {
                pair!(argv, "--duration", ask!("Recording duration", "30s"));
                pair!(argv, "--format", "jsonl");
            } else {
                pair!(argv, "--format", "json");
            }
            job(a, title, argv, timed)?;
        }
        _ => {}
    }
    Ok(())
}
pub(super) fn key(a: &mut App, t: &mut Terminal, k: KeyEvent, h: usize) -> Result<bool> {
    if k.code == Char('c') && k.modifiers.contains(KeyModifiers::CONTROL) {
        if let Page::Job(i) = a.page {
            a.jobs[i].stop();
            return Ok(true);
        }
        return Ok(false);
    }
    if matches!(k.code, Char('q') | Esc) {
        if a.back() {
            return Ok(true);
        }
        if a.jobs
            .iter()
            .any(|j| j.status.is_none() || (j.recording.is_some() && !j.saved))
        {
            let v = t.prompt(
                "Quit",
                "Leave unsaved measurements? Type yes, or Esc to return.",
                "",
            )?;
            return Ok(v.as_deref() != Some("yes"));
        }
        return Ok(false);
    }
    let delta = match k.code {
        Down | Char('j') => 1,
        Up | Char('k') => -1,
        PageDown => h.saturating_sub(6).max(1) as isize,
        PageUp => -(h.saturating_sub(6).max(1) as isize),
        Home => isize::MIN,
        End | Char('G') => isize::MAX,
        _ => 0,
    };
    if delta != 0 {
        if a.page == Page::Inventory {
            a.select(delta)
        } else {
            a.pos = a
                .pos
                .saturating_add_signed(delta)
                .min(a.choices(t.size.0 as usize).len().saturating_sub(1))
        }
        return Ok(true);
    }
    if k.code == Char('/') {
        if a.page == Page::Inventory {
            if let Some(q) = t.prompt("Filter maps", "Name, pin path, ID or type:TYPE", &a.query)? {
                a.query = q;
                a.select(0);
            }
        } else if let Some(q) = t.prompt("Find", "Search rows", "")? {
            let choices = a.choices(t.size.0 as usize);
            if let Some(idx) = choices
                .iter()
                .position(|s| s.to_lowercase().contains(&q.to_lowercase()))
            {
                a.pos = idx
            } else {
                a.message = "No matches".into()
            }
        }
        return Ok(true);
    }
    if k.code == Enter {
        match a.page {
            Page::Inventory => {
                if a.row().is_some() {
                    a.push(Page::Detail)
                }
            }
            Page::Actions | Page::RecordMenu => {
                let choices = if a.page == Page::RecordMenu {
                    record_menu(a)
                } else {
                    menu(a)
                };
                if let Some(id) = choices.get(a.pos).map(|v| v.id) {
                    a.back();
                    run_action(a, t, id)?;
                }
            }
            Page::Sort => {
                let sort = ["id", "name", "type", "programs", "capacity"][a.pos.min(4)];
                a.sort = sort.into();
                a.reverse = false;
                a.back();
                a.resort();
            }
            Page::Types => {
                let chosen = a.choices(t.size.0 as usize).get(a.pos).cloned();
                if let Some(s) = chosen {
                    a.query = format!("type:{}", s.split_whitespace().next().unwrap_or(""));
                    a.back();
                    a.select(0);
                }
            }
            Page::Windows => {
                a.window = a
                    .items
                    .get(a.pos)
                    .and_then(|v| v["envelope"]["id"].as_str())
                    .map(str::to_owned);
                a.back();
                a.refresh()?;
            }
            Page::Document | Page::Job(_) => {
                if let Some(v) = a.objects.get(a.pos).cloned() {
                    if let Page::Job(i) = a.page {
                        if a.jobs[i].title == "Browse keys" && v["key_hex"].is_string() {
                            let mut args = words("read");
                            args.extend([
                                "--map".into(),
                                show(&v["map"]["id"]),
                                "--key-hex".into(),
                                show(&v["key_hex"]),
                                "--format".into(),
                                "json".into(),
                            ]);
                            ensure!(
                                a.row().is_some_and(|r| r["id"] == v["map"]["id"]),
                                "Select the original map to read this key."
                            );
                            job(a, "Read a key or slot", args, false)?;
                            return Ok(true);
                        }
                    }
                    let text = jobs::details(&v, terminal::size()?.0.saturating_sub(3) as usize);
                    a.document("Record details", text, vec![]);
                }
            }
            _ => {}
        }
        return Ok(true);
    }
    if let Page::Job(i) = a.page {
        if k.code == Char(' ') {
            let j = &mut a.jobs[i];
            j.held_view = !j.held_view;
            a.message = if j.held_view {
                "View held · collection continues"
            } else {
                "Following recording"
            }
            .into();
        }
        if k.code == Char('i') {
            if let Some(path) = &a.jobs[i].recording {
                let (view, _) = records::file_report(path)?;
                let facts = view
                    .get("coverage")
                    .cloned()
                    .unwrap_or_else(|| json!({"source":view["ready"],"end":view["end"]}));
                a.document(
                    "Source coverage",
                    jobs::details(&facts, terminal::size()?.0.saturating_sub(3) as usize),
                    vec![],
                );
            }
            return Ok(true);
        }
        if k.code == Char('x') {
            a.jobs[i].stop();
        }
        if k.code == Char('s') {
            let p = t.prompt("Save recording", "New recording path", "")?;
            if let Some(p) = p.filter(|v| !v.is_empty()) {
                let job = &a.jobs[i];
                ensure!(
                    job.status.is_some(),
                    "Stop the recording before saving the complete window."
                );
                let bytes = std::fs::read(job.recording.as_ref().unwrap_or(&job.path))?;
                crate::storage::save_bytes(Path::new(&p), &bytes)?;
                a.jobs[i].saved = true;
                a.message = format!("Saved {p}");
            }
        }
        return Ok(true);
    }
    if a.page == Page::Sort && k.code == Char('R') {
        a.reverse = !a.reverse;
        a.resort();
        return Ok(true);
    }
    if !matches!(a.page, Page::Inventory | Page::Detail) {
        return Ok(true);
    }
    match k.code {
        Char('w') => {
            ensure!(!record_menu(a).is_empty(), "Select a current map.");
            a.push(Page::RecordMenu);
        }
        Char('A') | F(2) => a.push(Page::Actions),
        Char('z') | F(6) => a.push(Page::Sort),
        Char('R') => {
            a.reverse = !a.reverse;
            a.resort();
        }
        Char('[') | Char(']') => {
            let n = a
                .items
                .iter()
                .position(|v| v["envelope"]["id"] == a.inventory["window"]["id"])
                .unwrap_or(0);
            let n = n
                .saturating_add_signed(if k.code == Char('[') { -1 } else { 1 })
                .min(a.items.len().saturating_sub(1));
            a.window = a
                .items
                .get(n)
                .and_then(|v| v["envelope"]["id"].as_str())
                .map(str::to_owned);
            a.refresh()?;
        }
        Char('?') => {
            let mut keys = vec![
                "↑↓ / j k   Select map",
                "Enter   Inspect selection",
                "A / F2   All actions",
                "/   Filter by name, pin, ID or type",
                "z / F6   Sort    R   Reverse",
                "T   Types    H   Process FD holders",
            ];
            if a.live {
                keys.extend([
                    "r   Record map creation and release on this host",
                    "Space   Pause or resume inventory refresh",
                ]);
            }
            keys.extend([
                "[ ]   Previous / next sample    f   Follow latest",
                "s   Save    o   Open recording",
                "Esc   Back    q   Quit",
            ]);
            a.document(
                "Keyboard",
                keys.into_iter().map(str::to_owned).collect(),
                vec![],
            );
        }
        Char(c) => {
            let id = match c {
                'v' => "read",
                'W' => "watch",
                'l' => "keys",
                'H' => "holders",
                'p' => "pid",
                'c' => "counter",
                'd' => "value",
                'r' | 'g' => "global",
                'h' => "history",
                't' => "window",
                'T' => "types",
                's' => "save",
                'o' => "open",
                'e' => "source",
                'a' => "all",
                'f' => "follow",
                ' ' => "pause",
                _ => return Ok(true),
            };
            run_action(a, t, id)?;
        }
        _ => {}
    }
    Ok(true)
}
