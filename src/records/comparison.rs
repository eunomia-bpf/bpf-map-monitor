use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::collections::{BTreeMap, BTreeSet};
fn policy(m: &Value, fd: bool) -> Value {
    let flags: Vec<_> = ["flags", "map_flags"]
        .iter()
        .filter_map(|k| m.get(k))
        .collect();
    let flags = flags
        .first()
        .and_then(|v| v.as_u64())
        .filter(|n| *n <= u32::MAX as u64 && flags.iter().all(|v| v.as_u64() == Some(*n)));
    let state = match &m["frozen"] {
        v if v == 1 || v == true => "frozen",
        v if v == 0 || v == false => {
            if fd {
                "not-frozen"
            } else {
                "reported-zero"
            }
        }
        _ => "unknown",
    };
    json!({"map_flags":flags,"program_value_access":match flags.map(|f|f&384){Some(0)=>"no-program-access-flag",Some(128)=>"read-only",Some(256)=>"write-only",Some(_)=>"conflicting",None=>"unknown"},"userspace_freeze":state,"freeze_source":if fd{"fdinfo"}else{"bpftool"}})
}
fn one(s: &Sample, mid: Option<u64>, pin: bool, pid: Option<u64>, captured: bool) -> Value {
    let v = &s.view;
    let target = if pin {
        v.get("pinned_map").filter(|v| !v.is_null() && captured)
    } else {
        mid.and_then(|id| s.map(id))
    };
    let actual = target.and_then(|m| m["id"].as_u64());
    let prog = pid.and_then(|p| s.program(p));
    let (relation, finding, action) = if v["scope_verified"] != true {
        (
            "unknown",
            "Observation scope could not be verified.".to_owned(),
            "Check machine, boot and mount identity; capture again in the intended context.",
        )
    } else if target.is_none() {
        if pin && (!captured || v["pin_path"].is_null()) {
            (
                "unknown",
                "No pin path was captured.".into(),
                "Capture again with --pin and the path used by the application or reader.",
            )
        } else {
            (
                "unknown",
                "The selected map was not observed at this target.".into(),
                "Check the path or ID, permissions and source status; disappearance is unproven.",
            )
        }
    } else {
        let m = target.unwrap();
        let id = actual.unwrap();
        if m.get("metadata_state").is_some() {
            ("id-enumerated",format!("Map ID {id} was enumerated. Its metadata was unavailable: {}",display(&m["metadata_error"])),"Check the source window and reopen a current inventory before inspecting this object.")
        } else if let Some(pid) = pid {
            match prog.and_then(|p|p["map_ids"].as_array()){
            None=>("unknown",format!("Program {pid} map references are unknown."),"Check the recorded program listing and reference query for this ID."),
            Some(ids) if ids.contains(&id.into())=>("listed",format!("Program {pid} lists map {id}."),"If values look wrong, check application input, map contents and which program ran."),
            _=>("not-listed",format!("Program {pid} does not list map {id}."),"Check the reader path, active program and reload stage before changing state.")}
        } else {
            ("map-observed",format!("Map {id} was observed."),"Check the intended program from the attachment or loader; compare its reported map IDs.")
        }
    };
    let ref_id = actual.or(mid.filter(|_| !pin));
    let refs = ref_id
        .filter(|_| v["scope_verified"] == true && matches!(s.status("programs"), "ok" | "partial"))
        .map(|n| {
            v["programs"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|p| {
                    p["map_ids"]
                        .as_array()
                        .is_some_and(|a| a.contains(&json!(n)))
                })
                .map(|p| selected(p, &["id", "name", "type"]))
                .collect::<Vec<_>>()
        });
    let pin_only = actual.is_some_and(|n| {
        let d = s.details(n);
        matches!(
            d["metadata_source"].as_str(),
            Some("pin lookup" | "read-only pin")
        )
    });
    let from_pin = actual.is_some() && (pin || pin_only);
    json!({"finding":finding,"next":action,"relation":relation,"map_id":actual,"access_policy":target.map(|m|policy(m,from_pin&&s.status("pin_read")=="ok"||v["sources"]["maps"]["backend"]=="libbpf")),
        "requested_id":mid,"pin":if (pin||from_pin)&&captured{v["pin_path"].clone()}else{Value::Null},"map":target,"program_id":pid,"program_map_ids":prog.map(|p|&p["map_ids"]),"program_refs_check":prog.map(|p|&p["map_refs_check"]),"program_ref_coverage":s.coverage(),"listed_by":refs.as_ref().map(|a|a.iter().map(|p|&p["id"]).collect::<Vec<_>>()),"referencing_programs":refs,"issues":v["issues"],"window":s.window(),"unreported_program_map_lists":s.omitted})
}
pub fn relations(s: &Sample, mid: Option<u64>, pin: Option<&str>) -> Result<(Value, i32)> {
    let v = &s.view;
    let window = selected(
        v,
        &[
            "node",
            "boot_id",
            "mount_namespace",
            "started_at",
            "finished_at",
        ],
    );
    if let Some(path) = pin {
        ensure!(Path::new(path).is_absolute(), "choose an absolute pin path");
        let map_id = s.map_id_at_pin(path);
        let (source, m) = if v["pin_path"] == path {
            let source = v["sources"].get("pin_read").unwrap_or(&v["sources"]["pin"]);
            let single = &v["pinned_map"];
            let conflict = v["pin_bindings"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|b| b["path"] == path && !single.is_null() && b["id"] != single["id"]);
            (
                source,
                if conflict {
                    Value::Null
                } else {
                    single.clone()
                },
            )
        } else if let Some(id) = map_id {
            let from_directory = v["pin_bindings"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|b| b["path"] == path && b["id"] == id);
            let role = if from_directory {
                "pin_directory"
            } else {
                "maps"
            };
            (
                &v["sources"][role],
                s.map(id).cloned().unwrap_or_else(|| json!({"id":id})),
            )
        } else {
            anyhow::bail!("this observation did not record the requested pin path");
        };
        let status = if m.is_null() {
            "unknown"
        } else if mid.is_some_and(|x| m["id"] != x) {
            "different-id"
        } else {
            "observed"
        };
        return Ok((
            json!({"relation":"pin","path":path,"expected_map_id":mid,"map":m,"binding":status,"scope_verified":v["scope_verified"],"window":window,"source":selected(source,&["status","reason"])}),
            i32::from(status != "observed" || v["scope_verified"] != true),
        ));
    }
    let id = mid.context("choose --map ID, --pid PID or --pin PATH")?;
    let facts = one(s, Some(id), false, None, true);
    let progs = facts["referencing_programs"].as_array().map(|a| {
        a.iter()
            .map(|p| {
                let mut r = p.clone();
                r["reference_check"] = s
                    .program(p["id"].as_u64().unwrap())
                    .expect("program in reference list")["map_refs_check"]
                    .clone();
                r
            })
            .collect::<Vec<_>>()
    });
    let coverage = if progs.is_none() {
        "unknown"
    } else if s.status("programs") != "ok" || s.omitted > 0 || facts["map"].is_null() {
        "partial"
    } else {
        "complete"
    };
    Ok((
        json!({"relation":"program","requested_map_id":id,"map":facts["map"],"programs":progs,"coverage":coverage,"coverage_scope":"programs visible in this inventory","scope_verified":v["scope_verified"],"time_verified":v["time_verified"],"window":window,"inventory_status":s.status("programs"),"listed_programs":s.programs().len(),"inventory_source":v["sources"]["programs"]["backend"].as_str().unwrap_or("bpftool"),"missing_reference_lists":s.omitted,"reference_checks":s.coverage(),"issues":v["issues"]}),
        i32::from(coverage != "complete"),
    ))
}
fn compare_inventory(a: &Sample, b: &Sample) -> Value {
    let reason = a.problem(b);
    let mut complete = reason.is_none();
    let mut by_type = BTreeMap::<String, Value>::new();
    let mut rows = vec![];
    let mut out = json!({});
    for (side, s) in [("before", a), ("after", b)] {
        let mut w = selected(
            &s.view,
            &[
                "id",
                "node",
                "machine_id",
                "boot_id",
                "mount_namespace",
                "started_at",
                "finished_at",
                "issues",
            ],
        );
        w["maps_status"] = s.status("maps").into();
        w["programs_status"] = s.status("programs").into();
        w["unresolved_programs"] = s.omitted.into();
        out[side] = w;
        complete &= s.status("maps") == "ok" && s.status("programs") == "ok" && s.omitted == 0;
        for (_, r) in s.maps() {
            let counts=by_type.entry(display(&r["type"])).or_insert_with(||json!({"observed_before":0,"observed_after":0,"newly_seen":0,"no_longer_seen":0,"modified":0,"uncertain":0}));
            let k = format!("observed_{side}");
            counts[&k] = (counts[&k].as_u64().unwrap() + 1).into()
        }
    }
    if reason.is_none() {
        for mid in a.map_ids().chain(b.map_ids()).collect::<BTreeSet<_>>() {
            let (x, y) = (a.details(mid), b.details(mid));
            let refs = if x["observed"] == true
                && y["observed"] == true
                && !x["ref_ids"].is_null()
                && !y["ref_ids"].is_null()
            {
                inventory::edges(a, b, mid)
            } else {
                Value::Null
            };
            let mut changes = inventory::changes(a, b, &x, &y, &refs);
            if changes == ["unchanged"] {
                continue;
            }
            let meta = b
                .map(mid)
                .or_else(|| a.map(mid))
                .expect("map in observation pair");
            let kind = display(&meta["type"]);
            let counts = by_type.get_mut(&kind).unwrap();
            let mut bump = |k: &str| counts[k] = (counts[k].as_u64().unwrap() + 1).into();
            if changes == ["added"] {
                bump("newly_seen");
                changes[0] = "newly seen"
            } else if changes == ["no longer observed"] {
                bump("no_longer_seen")
            }
            if changes
                .iter()
                .any(|s| matches!(*s, "metadata changed" | "references changed"))
            {
                bump("modified")
            }
            if changes
                .iter()
                .any(|s| matches!(*s, "unknown" | "no observed change"))
            {
                bump("uncertain");
                complete = false
            }
            rows.push(json!({"id":mid,"name":meta["name"].as_str().unwrap_or(""),"type":meta.get("type").cloned().unwrap_or(json!("unknown")),"changes":changes,"before":x,"after":y,"reference_changes":refs}));
        }
    } else {
        for t in by_type.values_mut() {
            for k in ["newly_seen", "no_longer_seen", "modified", "uncertain"] {
                t[k] = Value::Null
            }
        }
    }
    out["rows"] = rows.into();
    out["by_type"] = json!(by_type);
    out["comparable"] = reason.is_none().into();
    out["reason"] = json!(reason);
    out["complete"] = complete.into();
    out
}
fn compare(
    a: &Sample,
    b: &Sample,
    mid: Option<u64>,
    pin: bool,
    expected: Option<&str>,
    first: Option<u64>,
    last: Option<u64>,
) -> Value {
    let captured = |s: &Sample| expected.is_none_or(|path| s.view["pin_path"] == path);
    let mut x = one(a, mid, pin, first, captured(a));
    let mut y = one(b, mid, pin, last, captured(b));
    let same = |k: &str| !a.view[k].is_null() && a.view[k] == b.view[k];
    let (state, mut finding) = if a.view["scope_verified"] != true
        || b.view["scope_verified"] != true
        || !same("machine_id")
        || !same("boot_id")
    {
        (
            "unknown",
            "Observation identity differs or could not be verified.".into(),
        )
    } else if pin && (!same("pin_path") || !same("mount_namespace")) {
        (
            "unknown",
            "The pin path or its mount namespace differs or is unknown.".into(),
        )
    } else if a.view["time_verified"] != true
        || b.view["time_verified"] != true
        || utc(&a.view["finished_at"]).ok() >= utc(&b.view["started_at"]).ok()
    {
        (
            "unknown",
            "The recorded windows overlap, are out of order or have inconsistent times.".into(),
        )
    } else if x["map_id"].is_null() || y["map_id"].is_null() {
        (
            "unknown",
            [("first", &x), ("second", &y)]
                .iter()
                .map(|(side, v)| {
                    if v["map_id"].is_null() {
                        format!("The {side} target is unknown.")
                    } else {
                        format!("The {side} read reported map {}.", v["map_id"])
                    }
                })
                .collect::<Vec<_>>()
                .join(" "),
        )
    } else if x["map_id"] != y["map_id"] {
        (
            "different-ids",
            format!(
                "The pin returned different map IDs: {} then {}.",
                x["map_id"], y["map_id"]
            ),
        )
    } else {
        ("same-id-observed",format!("Both windows report map ID {}. Its lifetime and contents between reads are unknown.",x["map_id"]))
    };
    if state != "unknown" && last.is_some() {
        finding = format!("{} {finding}", display(&y["finding"]))
    }
    let action=if state=="unknown"{"Check both observation scopes, source errors and collection order before comparing."}else if y["relation"]=="not-listed"{"Check the active program, the path the reader opens and any map FD it already holds."}else if last.is_some()&&y["relation"]=="unknown"{y["next"].as_str().unwrap()}else if state=="different-ids"{"If the application reloaded, check which entries it should retain and whether it restored them."}else{"Check application counters or values if state continuity matters."}.to_owned();
    let mut out = json!({"finding":finding,"next":action,"comparison":state});
    if let Some(path) = expected {
        out["requested_path"] = path.into();
        if !captured(a) || !captured(b) {
            out["comparison"] = "unknown".into();
            out["finding"] = "The requested pin path was not captured in both windows.".into()
        }
        for (r, s) in [(&mut x, a), (&mut y, b)] {
            r["pin_captured"] = captured(s).into();
            for (k, names) in [
                ("pin_source", ["pin_read", "pin"]),
                ("program_source", ["program_refs", "programs"]),
            ] {
                r[k] = names
                    .iter()
                    .find_map(|n| {
                        s.view["sources"].get(n).map(|source| {
                            let mut info =
                                selected(source, &["started_at", "finished_at", "status"]);
                            info["source"] = (*n).into();
                            info
                        })
                    })
                    .filter(|_| k != "pin_source" || captured(s))
                    .unwrap_or(Value::Null)
            }
        }
    }
    out["before"] = x;
    out["after"] = y;
    out
}
fn flag_id(a: &Args, k: &str) -> Result<Option<u64>> {
    Ok(a.get(k).map(str::parse).transpose()?)
}
fn sample(a: &Args, key: &str, expected: &str) -> Result<Sample> {
    let path = Path::new(a.get(key).context("missing inventory file")?);
    let v = input::json(&read(path, 14 * MIB)?)?;
    ensure!(
        a.get(expected).is_none_or(|id| v["id"] == id),
        "the supplied observation ID differs from the saved evidence"
    );
    Sample::new(&v, path.file_name().and_then(|n| n.to_str()).unwrap_or(""))
}
pub fn run(args: &Args) -> Result<i32> {
    let a = sample(args, "before", "expect_before_id")?;
    let b = sample(args, "after", "expect_after_id")?;
    let binding = args.route == ["diff", "bindings"];
    let diff = args.route == ["diff", "inventory"];
    let data = if diff {
        compare_inventory(&a, &b)
    } else {
        let path = if binding {
            let p = args.get("pin").context("missing pin path")?;
            ensure!(Path::new(p).is_absolute(), "choose an absolute pin path");
            Some(p)
        } else {
            None
        };
        compare(
            &a,
            &b,
            flag_id(args, "map")?,
            binding || args.flag("pin"),
            path,
            flag_id(args, "before_program")?,
            flag_id(args, if binding { "after_program" } else { "program" })?,
        )
    };
    if let Some(path) = args.get("html") {
        super::html::report(Path::new(path), &data, &[&a, &b])?
    }
    print_report(args, &data)?;
    Ok(i32::from(if binding {
        data["comparison"] == "unknown"
            || ["before", "after"]
                .iter()
                .any(|k| !data[*k]["program_id"].is_null() && data[*k]["relation"] == "unknown")
    } else {
        diff && data["complete"] != true
    }))
}
pub fn legacy(a: &Args, s: &Sample) -> Result<i32> {
    let v = &s.view;
    ensure!(
        a.get("expect_id").is_none_or(|id| v["id"] == id),
        "the supplied observation ID differs from the saved evidence"
    );
    let data = match a.route.get(1).map(String::as_str) {
        Some("source") => {
            let role = a.get("source").context("select the source")?;
            let mut src = v["sources"]
                .get(role)
                .context("this source was not requested during capture")?
                .clone();
            for k in ["stdout", "stderr"] {
                let b64 = src
                    .as_object_mut()
                    .unwrap()
                    .remove(&format!("{k}_b64"))
                    .unwrap();
                let b = STANDARD.decode(b64.as_str().unwrap())?;
                src[k] = decode_text(&b).into()
            }
            src
        }
        Some("list") => {
            let programs = a.flag("programs");
            let kind = if programs { "programs" } else { "maps" };
            let mut rows: BTreeMap<_, &Value> = if programs {
                s.programs().collect()
            } else if v["scope_verified"] == true {
                s.maps().collect()
            } else {
                v["maps"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| (r["id"].as_u64().unwrap(), r))
                    .collect()
            };
            let mut known = s.status(kind) == "ok";
            let mut issues = v["issues"].clone();
            if let Some(pid) = flag_id(a, "program")? {
                let mut message = None;
                known = false;
                if v["scope_verified"] != true || !matches!(s.status("programs"), "ok" | "partial")
                {
                    rows.clear();
                    message = Some(
                        "Cannot associate the selected program with maps in this observation."
                            .into(),
                    )
                } else if let Some(ids) = s.program(pid).and_then(|p| p["map_ids"].as_array()) {
                    let ids: BTreeSet<_> = ids.iter().filter_map(Value::as_u64).collect();
                    rows.retain(|m, _| ids.contains(m));
                    let missing: Vec<_> = ids
                        .into_iter()
                        .filter(|id| !rows.contains_key(id))
                        .map(|id| id.to_string())
                        .collect();
                    known = missing.is_empty();
                    if !known {
                        message = Some(format!(
                            "referenced IDs absent from the map listing: {}",
                            missing.join(", ")
                        ))
                    }
                } else {
                    rows.clear();
                    let mut text = format!("map references for program {pid} are unknown");
                    if let Some(why) = s
                        .program(pid)
                        .and_then(|p| p["map_refs_check"]["reason"].as_str())
                    {
                        text += &format!(": {why}")
                    }
                    message = Some(text)
                }
                if let Some(msg) = message {
                    issues.as_array_mut().unwrap().push(msg.into())
                }
            }
            if let Some(name) = a.get("name") {
                let lower = name.to_lowercase();
                rows.retain(|_, m| {
                    m["name"]
                        .as_str()
                        .unwrap_or("")
                        .to_lowercase()
                        .contains(&lower)
                })
            }
            json!({"kind":kind,"rows":rows.into_values().collect::<Vec<_>>(),"selection_known":known,"issues":issues,"window":s.window()})
        }
        Some("inspect") => one(
            s,
            flag_id(a, "map")?,
            a.flag("pin"),
            flag_id(a, "program")?,
            true,
        ),
        _ => bail!("choose a saved inventory operation"),
    };
    if let Some(path) = a.get("html") {
        super::html::report(Path::new(path), &data, &[s])?
    }
    print_report(a, &data)?;
    Ok(0)
}
pub fn export_session(a: &Args, s: &Session) -> Result<i32> {
    super::html::workspace(a, s)
}
pub fn lines(v: &Value) -> Option<Vec<String>> {
    if v.get("by_type").is_some() {
        let mut lines = vec![
            "Inventory comparison".into(),
            format!(
                "Before  {}  {}",
                display(&v["before"]["node"]),
                display(&v["before"]["started_at"])
            ),
            format!(
                "After   {}  {}",
                display(&v["after"]["node"]),
                display(&v["after"]["started_at"])
            ),
        ];
        if let Some(reason) = v["reason"].as_str() {
            lines.push(reason.into())
        }
        for r in v["rows"].as_array().into_iter().flatten() {
            lines.push(format!(
                "#{}   {}   {}",
                r["id"],
                display(&r["name"]),
                r["changes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(display)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            for k in [
                "newly_listed",
                "no_longer_listed",
                "newly_listed_unconfirmed",
                "no_longer_listed_unconfirmed",
            ] {
                if r["reference_changes"][k]
                    .as_array()
                    .is_some_and(|a| !a.is_empty())
                {
                    lines.push(format!(
                        "  {}   {}",
                        k.replace('_', " "),
                        r["reference_changes"][k]
                    ))
                }
            }
        }
        if v["comparable"] == true && v["rows"].as_array().is_some_and(Vec::is_empty) {
            lines.push("No differences identified among the observed maps.".into())
        }
        return Some(lines);
    }
    if v["relation"] == "program" {
        let mut text = vec![format!(
            "Map #{}   {}   Direct program references",
            v["requested_map_id"],
            display(&v["map"]["name"])
        )];
        for p in v["programs"].as_array().into_iter().flatten() {
            text.push(format!(
                "Program #{}  {}  {}",
                p["id"],
                display(&p["name"]),
                display(&p["type"])
            ))
        }
        text.push(format!(
            "Coverage {}   {} listed programs",
            display(&v["coverage"]),
            v["listed_programs"]
        ));
        return Some(text);
    }
    if let Some(f) = v["finding"].as_str() {
        let mut text = vec![];
        if let Some(path) = v["requested_path"].as_str() {
            text.push(format!("Pin  {path}"))
        }
        text.push(f.into());
        for k in ["before", "after"] {
            if let Some(s) = v.get(k) {
                text.push(format!(
                    "{}   {}   {}",
                    k,
                    display(&s["window"]["started_at"]),
                    display(&s["finding"])
                ));
                if !s["program_id"].is_null() {
                    text.push(format!(
                        "  Program #{}  directly referenced map IDs  {}",
                        s["program_id"], s["program_map_ids"]
                    ))
                }
            }
        }
        if let Some(target) = v["map"].as_object() {
            for (k, val) in target {
                text.push(format!("{k:<16}  {}", display(val)))
            }
        }
        if let Some(action) = v["next"].as_str() {
            text.push(format!("Next  {action}"))
        }
        return Some(text);
    }
    if let Some(kind) = v["kind"].as_str() {
        let mut text = vec![format!(
            "{}   {}   {}",
            kind,
            display(&v["window"]["node"]),
            display(&v["window"]["started_at"])
        )];
        for r in v["rows"].as_array().into_iter().flatten() {
            text.push(format!(
                "#{}   {}   {}",
                r["id"],
                display(&r["name"]),
                display(&r["type"])
            ))
        }
        return Some(text);
    }
    None
}
