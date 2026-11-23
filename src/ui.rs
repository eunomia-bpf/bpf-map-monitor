//! Inventory, selected-map tools and bounded recording windows.
mod actions;
mod jobs;
mod layout;
use crate::{args::Args, records};
use anyhow::{ensure, Context, Result};
use crossterm::{
    cursor,
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute, queue,
    style::{Attribute, Color, Print, ResetColor, SetAttribute, SetForegroundColor},
    terminal::{self, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen},
};
use layout::{Frame, Style};
use serde_json::{json, Value};
use std::{
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver},
    time::{Duration, Instant},
};
fn show(v: &Value) -> String {
    match v {
        Value::Null => "Unknown".into(),
        Value::String(s) => s.clone(),
        _ => v.to_string(),
    }
}
fn name(v: &Value) -> String {
    v["name"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or("(unnamed)")
        .into()
}
fn pretty(v: &Value) -> Vec<String> {
    serde_json::to_string_pretty(v)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}
const SESSION: &str = "bpf-map-monitor/monitor-session/v1";
#[derive(Clone, PartialEq)]
enum Page {
    Inventory,
    Detail,
    Actions,
    RecordMenu,
    Sort,
    Types,
    Windows,
    Document,
    Job(usize),
}
struct PreviousPage {
    page: Page,
    pos: usize,
    title: String,
    lines: Vec<String>,
    objects: Vec<Value>,
}
struct App {
    items: Vec<Value>,
    selected: Option<String>,
    window: Option<String>,
    evicted: u64,
    gaps: Vec<Value>,
    history: bool,
    query: String,
    sort: String,
    reverse: bool,
    inventory: Value,
    view: Value,
    page: Page,
    stack: Vec<PreviousPage>,
    pos: usize,
    doc_title: String,
    doc: Vec<String>,
    objects: Vec<Value>,
    message: String,
    live: bool,
    paused: bool,
    period: Duration,
    next: Instant,
    backend: Option<String>,
    pin: Option<String>,
    pin_dir: Option<String>,
    rx: Option<Receiver<Result<Value>>>,
    jobs: Vec<jobs::Job>,
    last_job_draw: Instant,
}
impl App {
    fn new(a: &Args) -> Result<Self> {
        let mut files = if let Some(s) = a.get("file") {
            vec![s.to_owned()]
        } else {
            a.many("files").to_vec()
        };
        let secs: f64 = a.get("interval").unwrap_or("3").parse()?;
        let mut app = Self {
            items: vec![],
            selected: None,
            window: None,
            evicted: 0,
            gaps: vec![],
            history: a.flag("include_history"),
            query: a.get("name").unwrap_or("").into(),
            sort: a.get("sort").unwrap_or("id").into(),
            reverse: a.flag("reverse"),
            inventory: Value::Null,
            view: Value::Null,
            page: Page::Inventory,
            stack: vec![],
            pos: 0,
            doc_title: String::new(),
            doc: vec![],
            objects: vec![],
            message: String::new(),
            live: files.is_empty(),
            paused: false,
            period: Duration::try_from_secs_f64(secs).context("Inventory interval is too long.")?,
            next: Instant::now(),
            backend: a.get("backend").map(str::to_owned),
            pin: a.get("pin").map(str::to_owned),
            pin_dir: a.get("pin_dir").map(str::to_owned),
            rx: None,
            jobs: vec![],
            last_job_draw: Instant::now(),
        };
        ensure!(files.len() <= 128, "Too many input files.");
        if files.len() > 1 {
            // Attachments identify their observation by digest and may be supplied first.
            files.sort_by_key(|f| {
                records::load_value(Path::new(f))
                    .ok()
                    .is_some_and(|v| v.get("observation_id").is_some())
            });
        }
        for f in files {
            app.open(Path::new(&f))?;
        }
        Ok(app)
    }
    fn session(&self) -> Value {
        json!({"schema":SESSION,"items":self.items,"selection":{"window":self.window,"key":self.selected,"query":self.query,"sort":self.sort,"reverse":self.reverse,"include_history":self.history},"evicted":self.evicted,"gap_before":self.gaps})
    }
    fn refresh(&mut self) -> Result<()> {
        if self.items.is_empty() {
            return Ok(());
        }
        (self.inventory, self.view) =
            records::terminal_inventory(&self.session(), self.history, &self.sort, self.reverse)?;
        if self.page == Page::Inventory || self.selected.is_none() {
            self.select(0);
        }
        Ok(())
    }
    fn resort(&mut self) {
        if self.inventory.get("rows").is_some() {
            records::order_inventory(&mut self.inventory, &self.sort, self.reverse);
            self.select(0);
        }
    }
    fn rows(&self) -> Vec<&Value> {
        self.inventory["rows"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|r| {
                if self.query.is_empty() {
                    return true;
                }
                records::map_matches(r, &self.query, false)
            })
            .collect()
    }
    fn selected_index(&self, rows: &[&Value]) -> usize {
        rows.iter()
            .position(|v| v["key"].as_str() == self.selected.as_deref())
            .unwrap_or(0)
    }
    fn row(&self) -> Option<&Value> {
        self.rows()
            .into_iter()
            .find(|v| v["key"].as_str() == self.selected.as_deref())
    }
    fn select(&mut self, step: isize) {
        let rows = self.rows();
        let idx = self
            .selected_index(&rows)
            .saturating_add_signed(step)
            .min(rows.len().saturating_sub(1));
        self.selected = rows
            .get(idx)
            .and_then(|r| r["key"].as_str())
            .map(str::to_owned);
    }
    fn push(&mut self, page: Page) {
        self.stack.push(PreviousPage {
            page: self.page.clone(),
            pos: self.pos,
            title: std::mem::take(&mut self.doc_title),
            lines: std::mem::take(&mut self.doc),
            objects: std::mem::take(&mut self.objects),
        });
        self.pos = 0;
        self.page = page
    }
    fn back(&mut self) -> bool {
        if let Some(prior) = self.stack.pop() {
            self.page = prior.page;
            self.pos = prior.pos;
            self.doc_title = prior.title;
            self.doc = prior.lines;
            self.objects = prior.objects;
            if self.page == Page::Inventory {
                self.select(0);
            }
            true
        } else {
            false
        }
    }
    fn document(&mut self, title: &str, lines: Vec<String>, objects: Vec<Value>) {
        self.push(Page::Document);
        self.doc_title = title.into();
        self.doc = lines;
        self.objects = objects;
    }
    fn add(&mut self, item: Value) -> Result<()> {
        if self
            .items
            .iter()
            .any(|v| v["envelope"]["id"] == item["envelope"]["id"])
        {
            return Ok(());
        }
        ensure!(
            item.to_string().len() <= 32 * 1024 * 1024,
            "This inventory exceeds the retention limit."
        );
        self.items.push(item);
        self.items.sort_by_key(|v| {
            v["envelope"]["observation"]["started_at"]
                .as_str()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        });
        while self.items.len() > 24
            || self
                .items
                .iter()
                .map(|v| v.to_string().len())
                .sum::<usize>()
                > 32 * 1024 * 1024
        {
            let victim = self
                .items
                .iter()
                .position(|i| i["envelope"]["id"].as_str() != self.window.as_deref())
                .unwrap_or(0);
            let removed = self.items.remove(victim);
            self.evicted += 1;
            let before = &removed["envelope"]["observation"]["before"];
            if !before["machine_id"].is_null() && !before["boot_id"].is_null() {
                if let Some(next) = self.items.iter().skip(victim).find(|v| {
                    let scope = &v["envelope"]["observation"]["before"];
                    ["machine_id", "boot_id", "mount_namespace"]
                        .iter()
                        .all(|key| before[*key] == scope[*key])
                }) {
                    let key = &next["envelope"]["id"];
                    if !self.gaps.contains(key) {
                        self.gaps.push(key.clone());
                    }
                }
            }
            self.gaps
                .retain(|g| self.items.iter().any(|i| i["envelope"]["id"] == *g));
        }
        self.refresh()
    }
    fn open(&mut self, path: &Path) -> Result<()> {
        if let Ok(mut v) = records::load_value(path) {
            if matches!(
                v["schema"].as_str(),
                Some("bpf-map-monitor/program-context/v1" | "bpf-map-monitor/related-evidence/v1")
            ) {
                let i = self
                    .items
                    .iter()
                    .position(|x| x["envelope"]["id"] == v["observation_id"])
                    .context("Open the inventory that owns this evidence first.")?;
                let mut trial = self.session();
                let list = trial["items"][i]["contexts"]
                    .as_array_mut()
                    .context("Invalid session attachment list.")?;
                if !list.contains(&v) {
                    list.push(v);
                }
                records::terminal_inventory(&trial, self.history, &self.sort, self.reverse)?;
                self.items[i]["contexts"] = trial["items"][i]["contexts"].clone();
                return self.refresh();
            }
            if v["schema"] == SESSION {
                let selection = &v["selection"];
                let history = selection["include_history"] == true;
                let reverse = selection["reverse"] == true;
                let sort = selection["sort"].as_str().unwrap_or("id").to_owned();
                let (inventory, view) = records::terminal_inventory(&v, history, &sort, reverse)?;
                self.window = selection["window"].as_str().map(str::to_owned);
                self.selected = selection["key"].as_str().map(str::to_owned);
                self.query = selection["query"].as_str().unwrap_or("").to_owned();
                self.history = history;
                self.reverse = reverse;
                self.sort = sort;
                self.evicted = v["evicted"].as_u64().unwrap_or(0);
                self.gaps = std::mem::take(
                    v["gap_before"]
                        .as_array_mut()
                        .context("Invalid retention gaps.")?,
                );
                self.items = std::mem::take(
                    v["items"]
                        .as_array_mut()
                        .context("Invalid session items.")?,
                );
                self.inventory = inventory;
                self.view = view;
                self.live = false;
                self.page = Page::Inventory;
                self.select(0);
                return Ok(());
            }
            if v.get("observation").is_some() {
                records::inventory_from_value(&v)?;
                self.live = false;
                self.page = Page::Inventory;
                return self.add(json!({"label":path.file_name().and_then(|s|s.to_str()).unwrap_or("inventory"),"contexts":[],"envelope":v}));
            }
        }
        let (v, _) = records::file_report(path)?;
        if v.get("map").is_some() && v.get("key_hex").is_some() {
            let (lines, objects) = jobs::values(&v);
            self.document("Key readings", lines, objects);
            return Ok(());
        }
        let (lines, objects) = jobs::recording(&v, false);
        let title = path.file_name().unwrap_or_default().to_string_lossy();
        self.document(&title, lines, objects);
        Ok(())
    }
    fn tick(&mut self) -> Result<bool> {
        let mut dirty = false;
        if let Some(rx) = &self.rx {
            match rx.try_recv() {
                Ok(res) => {
                    self.rx = None;
                    if self.live && !self.paused {
                        dirty = true;
                        self.next = Instant::now()
                            .checked_add(self.period)
                            .context("Interval is too long.")?;
                        match res {
                            Ok(v) => {
                                self.add(json!({"label":"live","envelope":v,"contexts":[]}))?
                            }
                            Err(e) => self.message = format!("Inventory unavailable · {e:#}"),
                        }
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.rx = None;
                    if self.live && !self.paused {
                        dirty = true;
                        self.paused = true;
                        self.message = "Inventory worker stopped.".into();
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if self.live && !self.paused && self.rx.is_none() && Instant::now() >= self.next {
            let (send, rx) = mpsc::sync_channel(1);
            self.rx = Some(rx);
            let (pin, backend, pin_dir) =
                (self.pin.clone(), self.backend.clone(), self.pin_dir.clone());
            std::thread::spawn(move || {
                let _ = send.send(crate::native::capture(
                    pin.as_deref(),
                    backend.as_deref(),
                    pin_dir.as_deref(),
                ));
            });
        }
        for job in &mut self.jobs {
            dirty |= job.tick()?;
        }
        if let Page::Job(i) = self.page {
            if !self.jobs[i].held_view && self.last_job_draw.elapsed() >= Duration::from_millis(250)
            {
                if self.jobs[i].changed() {
                    (self.doc, self.objects) = self.jobs[i].window()?;
                    dirty = true;
                }
                self.last_job_draw = Instant::now();
            }
        }
        Ok(dirty)
    }
    fn choices(&self, width: usize) -> std::borrow::Cow<'_, [String]> {
        let items: Vec<String> = match self.page {
            Page::RecordMenu => actions::record_menu(self)
                .into_iter()
                .map(|a| a.title.to_owned())
                .collect(),
            Page::Actions => actions::menu(self)
                .into_iter()
                .map(|a| a.title.to_owned())
                .collect(),
            Page::Sort => [
                "ID",
                "Map name",
                "Map type",
                "Referencing programs",
                "Capacity",
            ]
            .map(str::to_owned)
            .to_vec(),
            Page::Types => self.inventory["observed_by_type"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(k, v)| format!("{k}  {v}"))
                .collect(),
            Page::Windows => self
                .items
                .iter()
                .map(|v| {
                    format!(
                        "{}  {}",
                        show(&v["envelope"]["observation"]["started_at"]),
                        show(&v["label"])
                    )
                })
                .collect(),
            Page::Detail => {
                let Some(r) = self.row() else {
                    return vec!["Selected map is no longer visible.".into()].into();
                };
                let mut l = layout::detail(r, &self.view, width.saturating_sub(2));
                l.push(String::new());
                l.push("Observation".into());
                l.extend(
                    ["first_seen", "last_seen", "metadata_source", "ref_coverage"]
                        .into_iter()
                        .map(|k| layout::field(&k.replace('_', " "), &r[k])),
                );
                if let Some(fields) = r["metadata"].as_object() {
                    l.push(String::new());
                    l.push("Map metadata".into());
                    for (k, v) in fields {
                        if !matches!(
                            k.as_str(),
                            "id" | "name" | "type" | "bytes_key" | "bytes_value" | "max_entries"
                        ) {
                            l.push(layout::field(&k.replace('_', " "), v));
                        }
                    }
                }
                l
            }
            _ => return std::borrow::Cow::Borrowed(&self.doc),
        };
        items.into()
    }
    fn frame(&self, w: usize, h: usize) -> Frame {
        if self.page == Page::Inventory {
            return layout::inventory(self, w, h);
        }
        let title = match self.page {
            Page::Detail => "Map details",
            Page::Actions => "Inventory actions",
            Page::RecordMenu => "Record map activity",
            Page::Sort => "Sort maps",
            Page::Types => "Map types",
            Page::Windows => "Inventory samples",
            Page::Job(i) => &self.jobs[i].title,
            _ => &self.doc_title,
        };
        let items = self.choices(w);
        let mut out = vec![(Style::Title, title.into()), (Style::Rule, "─".repeat(w))];
        let room = h.saturating_sub(5);
        let pos = self.pos.min(items.len().saturating_sub(1));
        let top = pos.saturating_sub(room.saturating_sub(1));
        for i in 0..room {
            let j = top + i;
            out.push((
                if j == pos {
                    Style::Selected
                } else {
                    Style::Normal
                },
                items
                    .get(j)
                    .map(|s| {
                        format!(
                            "{} {}",
                            if j == pos { "›" } else { " " },
                            layout::clip(s, w.saturating_sub(2))
                        )
                    })
                    .unwrap_or_default(),
            ));
        }
        out.push((Style::Muted, self.message.clone()));
        out.push((Style::Rule, "─".repeat(w)));
        out.push((
            Style::Title,
            match self.page {
                Page::Job(_) => "Enter Details  Space Hold  i Coverage  x Stop  s Save  Esc Back",
                Page::Detail => "↑↓ Scroll  v Read  W Watch  A Actions  Esc Back",
                _ => "↑↓ Move  Enter Select  / Find  Esc Back",
            }
            .into(),
        ));
        out
    }
}
struct Terminal {
    last: Frame,
    size: (u16, u16),
}
impl Terminal {
    fn enter() -> Result<Self> {
        ensure!(
            io::stdin().is_terminal() && io::stdout().is_terminal(),
            "Open the TUI in an interactive terminal."
        );
        terminal::enable_raw_mode()?;
        let guard = Self {
            last: vec![],
            size: (0, 0),
        };
        execute!(io::stdout(), EnterAlternateScreen, cursor::Hide)?;
        Ok(guard)
    }
    fn paint(&mut self, frame: Frame) -> Result<()> {
        let mut out = io::stdout().lock();
        let size = terminal::size()?;
        if size != self.size {
            self.last.clear();
            queue!(out, Clear(ClearType::All))?;
            self.size = size;
        }
        for (i, (style, line)) in frame.iter().take(size.1 as usize).enumerate() {
            if matches!(self.last.get(i),Some((old,text)) if old==style && text==line) {
                continue;
            }
            queue!(
                out,
                cursor::MoveTo(0, i as u16),
                SetAttribute(Attribute::Reset),
                ResetColor,
                Clear(ClearType::CurrentLine)
            )?;
            let colors = std::env::var_os("NO_COLOR").is_none();
            match style {
                Style::Title => {
                    queue!(out, SetAttribute(Attribute::Bold))?;
                    if colors {
                        queue!(out, SetForegroundColor(Color::Cyan))?
                    }
                }
                Style::Muted | Style::Rule => queue!(out, SetAttribute(Attribute::Dim))?,
                Style::Selected => queue!(out, SetAttribute(Attribute::Reverse))?,
                _ => {}
            }
            let display = layout::clip(line, size.0 as usize);
            if *style == Style::Selected && display.contains(" │ ") {
                let (left, right) = display.split_once(" │ ").unwrap();
                queue!(
                    out,
                    Print(left),
                    SetAttribute(Attribute::Reset),
                    Print(" │ "),
                    Print(right)
                )?
            } else {
                queue!(out, Print(display))?
            }
        }
        for i in frame.len()..self.last.len().min(size.1 as usize) {
            queue!(
                out,
                cursor::MoveTo(0, i as u16),
                Clear(ClearType::CurrentLine)
            )?;
        }
        queue!(out, SetAttribute(Attribute::Reset), ResetColor)?;
        out.flush()?;
        self.last = frame;
        Ok(())
    }
    fn prompt(&mut self, title: &str, label: &str, initial: &str) -> Result<Option<String>> {
        let mut chars: Vec<char> = initial.chars().collect();
        let mut pos = chars.len();
        loop {
            let s: String = chars.iter().collect();
            let left: String = chars[..pos].iter().collect();
            let right: String = chars[pos..].iter().collect();
            self.paint(vec![
                (Style::Title, title.into()),
                (Style::Normal, label.into()),
                (Style::Selected, format!("{left}▏{right}")),
                (
                    Style::Muted,
                    "Enter Confirm    Ctrl-U Clear    Esc Back".into(),
                ),
            ])?;
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Release {
                    continue;
                }
                match key.code {
                    KeyCode::Esc => return Ok(None),
                    KeyCode::Enter => return Ok(Some(s)),
                    KeyCode::Left => pos = pos.saturating_sub(1),
                    KeyCode::Right => pos = (pos + 1).min(chars.len()),
                    KeyCode::Home => pos = 0,
                    KeyCode::End => pos = chars.len(),
                    KeyCode::Backspace if pos > 0 => {
                        pos -= 1;
                        chars.remove(pos);
                    }
                    KeyCode::Delete if pos < chars.len() => {
                        chars.remove(pos);
                    }
                    KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        chars.clear();
                        pos = 0;
                    }
                    KeyCode::Char(c) if !c.is_control() && chars.len() < 8192 => {
                        chars.insert(pos, c);
                        pos += 1;
                    }
                    _ => {}
                }
            }
        }
    }
}
impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = execute!(
            io::stdout(),
            SetAttribute(Attribute::Reset),
            ResetColor,
            cursor::Show,
            LeaveAlternateScreen
        );
        let _ = terminal::disable_raw_mode();
    }
}
pub fn run(a: &Args) -> Result<i32> {
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "Open the TUI in a terminal. Use bpf-map-monitor report FILE to print a saved result."
    );
    let mut app = App::new(a)?;
    let mut term = Terminal::enter()?;
    let mut dirty = true;
    loop {
        match app.tick() {
            Ok(changed) => dirty |= changed,
            Err(e) => {
                app.message = format!("{e:#}");
                dirty = true;
            }
        }
        let (w, h) = terminal::size()?;
        if dirty || term.size != (w, h) {
            term.paint(app.frame(w as usize, h as usize))?;
            dirty = false;
        }
        if event::poll(Duration::from_millis(100))? {
            if let Event::Key(k) = event::read()? {
                if k.kind != KeyEventKind::Release {
                    dirty = true;
                    match actions::key(&mut app, &mut term, k, h as usize) {
                        Ok(false) => break,
                        Ok(true) => {}
                        Err(e) => app.message = format!("{e:#}"),
                    }
                }
            }
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_flight_scan_cannot_change_a_paused_inventory() {
        fn complete(app: &mut App, result: Result<Value>) {
            let (tx, rx) = mpsc::channel();
            app.rx = Some(rx);
            tx.send(result).unwrap();
            app.tick().unwrap();
        }
        let mut app = App::new(&Args::default()).unwrap();
        let first = records::load_value(Path::new("tests/fixtures/inventory-before.json")).unwrap();
        let second = records::load_value(Path::new("tests/fixtures/inventory-after.json")).unwrap();
        complete(&mut app, Ok(first));
        let displayed = app.inventory.clone();
        app.paused = true;
        complete(&mut app, Ok(second.clone()));
        complete(&mut app, Err(anyhow::anyhow!("late scan failure")));
        let (tx, rx) = mpsc::channel();
        app.rx = Some(rx);
        drop(tx);
        assert!(!app.tick().unwrap());
        assert_eq!(app.inventory, displayed);
        assert_eq!(app.items.len(), 1);
        assert!(app.message.is_empty());
        app.paused = false;
        complete(&mut app, Ok(second));
        assert_eq!(app.items.len(), 2);
        assert_ne!(app.inventory["window"], displayed["window"]);
    }
}
