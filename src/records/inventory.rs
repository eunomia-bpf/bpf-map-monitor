use super::{input::*, observation};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
};
pub type Id = u64;
enum MapRow {
    Listed(usize),
    Pin,
}
pub struct Sample {
    pub envelope: Value,
    pub contexts: Vec<Value>,
    pub view: Value,
    pub label: String,
    map_rows: BTreeMap<Id, MapRow>,
    program_rows: BTreeMap<Id, usize>,
    pin_paths: BTreeMap<Id, Vec<String>>,
    pub refs: BTreeMap<Id, Vec<Id>>,
    pub omitted: usize,
    pub scope: String,
}
impl Sample {
    pub fn new(envelope: &Value, label: &str) -> Result<Self> {
        let view = observation::decode(envelope)?;
        fn positions(rows: &Value) -> impl Iterator<Item = (Id, usize)> + '_ {
            rows.as_array()
                .expect("validated inventory rows")
                .iter()
                .enumerate()
                .map(|(i, r)| (r["id"].as_u64().expect("validated object ID"), i))
        }
        let mut map_rows: BTreeMap<_, _> = positions(&view["maps"])
            .map(|(id, i)| (id, MapRow::Listed(i)))
            .collect();
        let program_rows: BTreeMap<_, _> = positions(&view["programs"]).collect();
        let mut refs = BTreeMap::<Id, Vec<Id>>::new();
        let mut omitted = 0;
        for (pid, &i) in &program_rows {
            let p = &view["programs"][i];
            if let Some(list) = p["map_ids"].as_array() {
                for m in list
                    .iter()
                    .filter_map(Value::as_u64)
                    .collect::<BTreeSet<_>>()
                {
                    refs.entry(m).or_default().push(*pid)
                }
            } else {
                omitted += 1
            }
        }
        let pin = view["pinned_map"]["id"]
            .as_u64()
            .filter(|id| match map_rows.get(id) {
                Some(MapRow::Listed(i)) => view["maps"][*i].get("metadata_state").is_some(),
                _ => true,
            });
        if let Some(id) = pin {
            map_rows.insert(id, MapRow::Pin);
        }
        let scope = match (view["machine_id"].as_str(), view["boot_id"].as_str()) {
            (Some(a), Some(b)) => format!("{a}:{b}"),
            _ => format!("unverified:{}", string(&view, "id")?),
        };
        Ok(Self {
            envelope: envelope.clone(),
            contexts: vec![],
            pin_paths: super::pins::by_map(&view),
            view,
            label: label.to_owned(),
            map_rows,
            program_rows,
            refs,
            omitted,
            scope,
        })
    }
    fn resolve_map(&self, row: &MapRow) -> &Value {
        match row {
            MapRow::Listed(i) => &self.view["maps"][*i],
            MapRow::Pin => &self.view["pinned_map"],
        }
    }
    pub fn map(&self, id: Id) -> Option<&Value> {
        self.map_rows.get(&id).map(|row| self.resolve_map(row))
    }
    pub fn maps(&self) -> impl Iterator<Item = (Id, &Value)> {
        self.map_rows
            .iter()
            .map(|(&id, row)| (id, self.resolve_map(row)))
    }
    pub fn map_id_at_pin(&self, path: &str) -> Option<Id> {
        self.pin_paths
            .iter()
            .find(|(_, paths)| paths.iter().any(|p| p == path))
            .map(|(id, _)| *id)
    }
    pub fn map_ids(&self) -> impl Iterator<Item = Id> + '_ {
        self.map_rows.keys().copied()
    }
    pub fn program(&self, id: Id) -> Option<&Value> {
        self.program_rows
            .get(&id)
            .map(|&i| &self.view["programs"][i])
    }
    pub fn programs(&self) -> impl ExactSizeIterator<Item = (Id, &Value)> {
        self.program_rows
            .iter()
            .map(|(&id, &i)| (id, &self.view["programs"][i]))
    }
    pub fn status(&self, role: &str) -> &str {
        self.view["sources"][role]["status"]
            .as_str()
            .unwrap_or("unavailable")
    }
    pub fn details(&self, id: Id) -> Value {
        let m = self.map(id);
        let progs_ok = matches!(self.status("programs"), "ok" | "partial")
            && self.view["scope_verified"] == true;
        let complete = progs_ok && self.omitted == 0 && self.status("programs") == "ok";
        let refs = self.refs.get(&id).map(Vec::as_slice).unwrap_or(&[]);
        let source = m.map(|_| {
            if matches!(self.map_rows.get(&id), Some(MapRow::Pin)) {
                if self.status("pin_read") == "ok" {
                    "read-only pin"
                } else {
                    "pin lookup"
                }
            } else if self.view["sources"]["maps"]["backend"] == "libbpf" {
                "native map listing"
            } else {
                "map listing"
            }
        });
        json!({"metadata":m.cloned().unwrap_or_else(||json!({})),"metadata_source":source,
            "observed":if m.is_some(){Some(true)}else if self.status("maps")=="ok"{Some(false)}else{None},
            "refs":complete.then_some(refs.len()),"ref_ids":progs_ok.then_some(refs),
            "ref_coverage":if complete{"complete"}else if progs_ok{"partial"}else{"unavailable"}})
    }
    pub fn coverage(&self) -> Value {
        let native = self.view["sources"]["programs"]["backend"] == "libbpf";
        if self.view["scope_verified"] != true
            || !matches!(self.status("programs"), "ok" | "partial")
            || (!self.program_rows.is_empty()
                && !native
                && self.view["sources"].get("program_refs").is_none())
        {
            return Value::Null;
        }
        let (mut verified, mut listed, mut gaps) = (0, 0, vec![]);
        for p in self.view["programs"].as_array().unwrap() {
            let c = &p["map_refs_check"];
            if c["status"] == "verified" {
                verified += 1
            } else if p.get("map_ids").is_some() {
                listed += 1
            } else {
                gaps.push(json!({"id":p["id"],"name":p["name"],"reason":c["reason"].as_str().unwrap_or("No reference list available")}))
            }
        }
        let mut result = json!({"listed":self.program_rows.len(),"kernel_verified":verified,"bpftool_only":listed,"unresolved_programs":gaps});
        if native {
            result["enumeration_complete"] = json!(self.status("programs") == "ok")
        }
        result
    }
    pub fn window(&self) -> Value {
        selected(&self.view, &["node", "started_at", "finished_at", "id"])
    }
    pub fn problem(&self, other: &Self) -> Option<&'static str> {
        if self.view["scope_verified"] != true || other.view["scope_verified"] != true {
            return Some("The machine, boot or mount namespace could not be verified.");
        }
        for (field, message) in [
            (
                "machine_id",
                "The inventories were recorded in different machines.",
            ),
            (
                "boot_id",
                "The inventories were recorded in different boots.",
            ),
            (
                "mount_namespace",
                "The inventories were recorded in different mount namespaces.",
            ),
        ] {
            if self.view[field] != other.view[field] {
                return Some(message);
            }
        }
        if self.view["time_verified"] != true || other.view["time_verified"] != true {
            return Some("At least one inventory has an unverified time window.");
        }
        if utc(&self.view["finished_at"]).ok() >= utc(&other.view["started_at"]).ok() {
            return Some("The inventory windows overlap or are out of order.");
        }
        None
    }
    pub fn usable(&self) -> bool {
        self.status("maps") == "ok"
            && self.status("programs") == "ok"
            && self.view["scope_verified"] == true
            && self.view["time_verified"] == true
            && (self.view["sources"].get("pin_directory").is_none()
                || self.status("pin_directory") == "ok")
            && (self.view["pin_path"].is_null() || !self.view["pinned_map"].is_null())
    }
}
pub fn edges(a: &Sample, b: &Sample, id: Id) -> Value {
    let mut v = json!({});
    for (k, x, y) in [("newly_listed", b, a), ("no_longer_listed", a, b)] {
        let (mut ok, mut unknown) = (vec![], vec![]);
        for pid in x.refs.get(&id).into_iter().flatten().filter(|p| {
            y.refs
                .get(&id)
                .is_none_or(|ids| ids.binary_search(p).is_err())
        }) {
            if y.program(*pid)
                .map_or(y.status("programs") == "ok", |p| p.get("map_ids").is_some())
            {
                ok.push(*pid)
            } else {
                unknown.push(*pid)
            }
        }
        v[k] = ok.into();
        v[format!("{k}_unconfirmed")] = unknown.into()
    }
    v
}
pub fn changes(a: &Sample, b: &Sample, x: &Value, y: &Value, edge: &Value) -> Vec<&'static str> {
    if a.problem(b).is_some() || x["observed"].is_null() || y["observed"].is_null() {
        return vec!["unknown"];
    }
    if y["observed"] != true {
        return vec![if x["observed"] == true {
            "no longer observed"
        } else {
            "not observed"
        }];
    }
    if x["observed"] != true {
        return vec!["added"];
    }
    let fields = [
        "name",
        "type",
        "flags",
        "map_flags",
        "bytes_key",
        "bytes_value",
        "key_size",
        "value_size",
        "max_entries",
        "frozen",
        "map_extra",
        "numa_node",
        "owner_prog_type",
        "owner_jited",
        "ifindex",
        "netns_dev",
        "netns_ino",
    ];
    let (l, r) = (&x["metadata"], &y["metadata"]);
    let keys: BTreeSet<_> = l
        .as_object()
        .unwrap()
        .keys()
        .chain(r.as_object().unwrap().keys())
        .filter(|s| fields.contains(&s.as_str()) || s.starts_with("btf_"))
        .collect();
    let mut diff = vec![];
    if keys
        .iter()
        .any(|&k| l.get(k).zip(r.get(k)).is_some_and(|(a, b)| a != b))
    {
        diff.push("metadata changed")
    }
    if x["ref_ids"].is_null() || y["ref_ids"].is_null() {
        diff.push("unknown");
        return diff;
    }
    let any = |k: &str| edge[k].as_array().is_some_and(|a| !a.is_empty());
    if any("newly_listed") || any("no_longer_listed") {
        diff.push("references changed")
    }
    if any("newly_listed_unconfirmed")
        || any("no_longer_listed_unconfirmed")
        || l.get("metadata_state").is_some()
        || r.get("metadata_state").is_some()
    {
        diff.push("unknown")
    }
    if !diff.is_empty() {
        return diff;
    }
    if keys
        .iter()
        .any(|&k| l.get(k).is_none() || r.get(k).is_none())
        || x["ref_coverage"] != y["ref_coverage"]
    {
        return vec!["unknown"];
    }
    vec![
        if y["ref_coverage"] == "complete" && a.status("maps") == "ok" && b.status("maps") == "ok" {
            "unchanged"
        } else {
            "no observed change"
        },
    ]
}
pub const SESSION: &str = "bpf-map-monitor/monitor-session/v1";
#[derive(Default)]
pub struct Session {
    pub samples: Vec<Sample>,
    selection: Value,
    pub evicted: u64,
    gaps: BTreeSet<String>,
}
impl Session {
    pub fn add(&mut self, val: &Value, label: &str) -> Result<()> {
        if val["schema"] != SESSION {
            let sample = Sample::new(val, label)?;
            if !self.samples.iter().any(|s| s.view["id"] == val["id"]) {
                ensure!(
                    self.samples.len() < 24,
                    "a session accepts up to 24 observations"
                );
                self.samples.push(sample);
            }
        } else {
            ensure!(
                self.samples.is_empty()
                    && fields(
                        val,
                        &["schema", "items", "selection", "evicted", "gap_before"]
                    ),
                "invalid saved monitor session"
            );
            let items = objects(&val["items"])?;
            ensure!(items.len() <= 24, "too many saved observations");
            let mut total = 0;
            for item in items {
                ensure!(
                    fields(item, &["label", "contexts", "envelope"]),
                    "invalid session item"
                );
                let name = string(item, "label")?;
                ensure!(
                    !name.is_empty()
                        && name.len() <= 255
                        && ![".", ".."].contains(&name)
                        && !name.contains(['/', '\\', ':', '\0']),
                    "invalid saved filename"
                );
                let contexts = objects(&item["contexts"])?;
                total += 1 + contexts.len();
                ensure!(total <= 128, "too many session inputs");
                let mut sample = Sample::new(&item["envelope"], name)?;
                for c in contexts {
                    super::html::context(&sample, c)?;
                    sample.contexts.push(c.clone());
                }
                self.samples.push(sample);
            }
            let ids: BTreeSet<_> = self
                .samples
                .iter()
                .map(|s| s.view["id"].as_str().unwrap())
                .collect();
            ensure!(
                ids.len() == items.len(),
                "duplicate observation in saved session"
            );
            self.evicted = val["evicted"].as_u64().context("invalid evicted count")?;
            let gaps = objects(&val["gap_before"])?;
            ensure!(gaps.len() <= items.len(), "too many retention gaps");
            for g in gaps {
                let k = g.as_str().context("invalid retention gap")?;
                ensure!(ids.contains(k), "unknown retention gap");
                self.gaps.insert(k.into());
            }
            let sel = &val["selection"];
            ensure!(
                sel.as_object().is_some_and(|o| o.keys().all(|k| matches!(
                    k.as_str(),
                    "window" | "key" | "query" | "sort" | "reverse" | "include_history"
                ))) && sel["query"].as_str().is_some_and(|s| s.len() <= 8192)
                    && sel.get("window").is_some()
                    && sel.get("key").is_some()
                    && (sel["window"].is_null()
                        || sel["window"].as_str().is_some_and(|s| ids.contains(s))),
                "invalid saved selection"
            );
            ensure!(
                sel.get("reverse").is_none_or(Value::is_boolean)
                    && sel.get("include_history").is_none_or(Value::is_boolean)
                    && sel.get("sort").is_none_or(|s| matches!(
                        s.as_str(),
                        Some("id" | "programs" | "type" | "name" | "capacity")
                    )),
                "invalid saved sort or history selection"
            );
            ensure!(
                sel.get("sort").is_some() == sel.get("reverse").is_some(),
                "invalid saved ordering"
            );
            if !sel["key"].is_null() {
                let (scope, map) = sel["key"]
                    .as_str()
                    .and_then(|s| s.rsplit_once(':'))
                    .context("invalid selected map key")?;
                let map = map
                    .parse::<u32>()
                    .ok()
                    .filter(|&n| n > 0 && n.to_string() == map)
                    .context("invalid selected map ID")?;
                let valid_scope = if let Some(digest) = scope.strip_prefix("unverified:") {
                    hex(&json!(digest), 64)
                } else if let Some((machine, boot)) = scope.split_once(':') {
                    hex(&json!(machine), 32)
                        && boot.len() == 36
                        && boot
                            .bytes()
                            .all(|b| b == b'-' || b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                } else {
                    false
                };
                ensure!(
                    valid_scope
                        && (self.evicted > 0
                            || self
                                .samples
                                .iter()
                                .any(|s| s.scope == scope
                                    && s.map_rows.contains_key(&u64::from(map)))),
                    "selected map was never observed in this scope"
                )
            }
            self.selection = sel.clone();
        }
        self.samples
            .sort_by_key(|s| utc(&s.view["started_at"]).ok());
        Ok(())
    }
    pub fn includes_history(&self) -> bool {
        self.selection["include_history"] == true
    }
    pub fn filter(&self) -> &str {
        self.selection["query"].as_str().unwrap_or("")
    }
    fn current_index(&self) -> Result<usize> {
        self.samples
            .iter()
            .position(|s| s.view["id"] == self.selection["window"])
            .or_else(|| self.samples.len().checked_sub(1))
            .context("no map observation available")
    }
    pub fn current(&self) -> Result<&Sample> {
        Ok(&self.samples[self.current_index()?])
    }
    pub fn into_current_view(mut self) -> Result<Value> {
        let index = self.current_index()?;
        Ok(self.samples.swap_remove(index).view)
    }
    pub fn inventory(&self, history: bool) -> Result<Value> {
        let item = self.current()?;
        let v = &item.view;
        let prior: Vec<_> = self
            .samples
            .iter()
            .take_while(|s| s.view["id"] != v["id"])
            .filter(|s| s.scope == item.scope)
            .collect();
        let mut span: BTreeMap<Id, (&Sample, &Sample)> = BTreeMap::new();
        for s in prior.iter().copied().chain(std::iter::once(item)) {
            for mid in s.map_ids() {
                span.entry(mid).and_modify(|e| e.1 = s).or_insert((s, s));
            }
        }
        let gap = self.gaps.contains(v["id"].as_str().unwrap());
        let mut rows = vec![];
        let mut counts = BTreeMap::<String, usize>::new();
        for (mid, (first, last)) in span {
            let mut row = item.details(mid);
            if row["observed"] != true && !history {
                continue;
            }
            let meta = last.map(mid).expect("map in observation span");
            if row["observed"] == true && meta.get("metadata_state").is_none() {
                if let Some(paths) = item.pin_paths.get(&mid) {
                    row["pin_paths"] = json!(paths);
                }
            }
            let diff = if gap {
                vec!["unknown"]
            } else if let Some(prev) = prior.last() {
                changes(
                    prev,
                    item,
                    &prev.details(mid),
                    &row,
                    &edges(prev, item, mid),
                )
            } else {
                vec!["baseline"]
            };
            for (k, val) in [
                ("key", json!(format!("{}:{mid}", item.scope))),
                ("id", mid.into()),
                ("name", meta["name"].as_str().unwrap_or("").into()),
                ("type", meta["type"].clone()),
                ("max_entries", meta["max_entries"].clone()),
                ("first_seen", first.view["started_at"].clone()),
                ("last_seen", last.view["started_at"].clone()),
                ("window", v["id"].clone()),
                ("timestamp", v["started_at"].clone()),
                ("scope", v["node"].clone()),
                ("label", item.label.clone().into()),
                ("change", diff[0].into()),
                ("changes", diff.into()),
            ] {
                row[k] = val
            }
            if row["observed"] == true && !row["type"].is_null() {
                *counts
                    .entry(display(&row["type"]).to_lowercase())
                    .or_default() += 1
            }
            rows.push(row)
        }
        let mut out = json!({"window":item.window(),"scope":selected(v,&["machine_id","boot_id","mount_namespace","scope_verified","time_verified"]),"samples":self.samples.len(),"evicted":self.evicted,"retention_gap_before":gap,"maps_status":item.status("maps"),"programs_status":item.status("programs"),"program_ref_coverage":item.coverage(),"visible_maps":(item.status("maps")=="ok").then(||v["maps"].as_array().unwrap().len()),"issues":v["issues"],"rows":rows,"observed_by_type":counts});
        if v["sources"]["maps"]["backend"] == "libbpf" {
            out["inventory_backend"] = "libbpf".into()
        }
        order(
            &mut out,
            self.selection["sort"].as_str().unwrap_or("id"),
            self.selection["reverse"] == true,
        );
        Ok(out)
    }
}
pub fn display(v: &Value) -> String {
    v.as_str().map(str::to_owned).unwrap_or_else(|| {
        if v.is_null() {
            "unknown".into()
        } else {
            v.to_string()
        }
    })
}
fn capacity(kind: &Value) -> Option<u8> {
    match kind.as_str() {
        Some(
            "hash" | "percpu_hash" | "lru_hash" | "lru_percpu_hash" | "lpm_trie" | "hash_of_maps"
            | "sockhash",
        ) => Some(0),
        Some(
            "array"
            | "percpu_array"
            | "prog_array"
            | "perf_event_array"
            | "cgroup_array"
            | "array_of_maps"
            | "sockmap"
            | "devmap"
            | "cpumap"
            | "xskmap"
            | "reuseport_sockarray",
        ) => Some(1),
        Some("ringbuf" | "user_ringbuf") => Some(2),
        Some("queue" | "stack") => Some(3),
        _ => match kind.as_u64() {
            Some(1 | 5 | 9 | 10 | 11 | 13 | 18) => Some(0),
            Some(2 | 3 | 4 | 6 | 8 | 12 | 14 | 15 | 16 | 17 | 20) => Some(1),
            Some(27 | 31) => Some(2),
            Some(22 | 23) => Some(3),
            _ => None,
        },
    }
}
pub fn capacity_label(row: &Value) -> String {
    let Some(n) = row["max_entries"]
        .as_u64()
        .filter(|_| row.get("observed").is_none_or(|v| *v == true))
    else {
        return "?".into();
    };
    let unit = match (capacity(&row["type"]), n) {
        (Some(0), 1) => "key",
        (Some(0), _) => "keys",
        (Some(1), 1) => "slot",
        (Some(1), _) => "slots",
        (Some(2), _) => "B",
        (Some(3), 1) => "element",
        (Some(3), _) => "elements",
        _ => "raw",
    };
    format!("{n} {unit}")
}
pub fn reference_count_label(row: &Value) -> String {
    row["refs"]
        .as_u64()
        .map(|n| n.to_string())
        .or_else(|| {
            row["ref_ids"]
                .as_array()
                .filter(|a| !a.is_empty())
                .map(|a| format!("≥{}", a.len()))
        })
        .unwrap_or_else(|| "?".into())
}
pub fn order(out: &mut Value, field: &str, reverse: bool) {
    let descending = matches!(field, "programs" | "capacity") != reverse;
    let rows = out["rows"].as_array_mut().unwrap();
    rows.sort_by_key(|r| r["id"].as_u64());
    rows.sort_by(|a, b| {
        let val = |r: &Value| match field {
            "name" if super::pins::uses_pin_name(r) => {
                Some((0, 0, super::pins::display_name(r).to_lowercase()))
            }
            "name" | "type" => {
                let s = display(&r[field]).to_lowercase();
                (!r[field].is_null() && !s.is_empty()).then_some((0, 0, s))
            }
            "programs" => r["refs"]
                .as_u64()
                .or_else(|| {
                    r["ref_ids"]
                        .as_array()
                        .filter(|v| !v.is_empty())
                        .map(|v| v.len() as u64)
                })
                .map(|n| (0, n, String::new())),
            "capacity" => capacity(&r["type"])
                .zip(r["max_entries"].as_u64())
                .filter(|_| r["observed"] == true)
                .map(|(unit, n)| (unit, n, String::new())),
            _ => Some((0, r["id"].as_u64().unwrap_or(0), String::new())),
        };
        match (val(a), val(b)) {
            (Some(x), Some(y)) => x.0.cmp(&y.0).then_with(|| {
                if descending {
                    (y.1, y.2).cmp(&(x.1, x.2))
                } else {
                    (x.1, x.2).cmp(&(y.1, y.2))
                }
            }),
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            _ => Ordering::Equal,
        }
    });
    out["sort"] = json!({"field":field,"descending":descending});
}
