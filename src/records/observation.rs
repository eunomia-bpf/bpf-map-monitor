use super::input::*;
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
const ID_FIELDS: &[&str] = &["machine_id", "boot_id", "mount_namespace"];
pub fn check_identity(v: &Value) -> Result<()> {
    ensure!(
        fields(v, &["node", "machine_id", "boot_id", "mount_namespace"])
            && v["node"]
                .as_str()
                .is_some_and(|s| s.chars().count() <= 255 && printable(s)),
        "invalid machine identity"
    );
    ensure!(
        v["machine_id"].is_null() || hex(&v["machine_id"], 32),
        "invalid machine ID"
    );
    if !v["boot_id"].is_null() {
        let s = string(v, "boot_id")?;
        ensure!(
            s.len() == 36
                && s.bytes()
                    .enumerate()
                    .all(|(i, b)| if [8, 13, 18, 23].contains(&i) {
                        b == b'-'
                    } else {
                        b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
                    }),
            "invalid boot ID"
        )
    }
    if !v["mount_namespace"].is_null() {
        ensure!(
            string(v, "mount_namespace")?
                .strip_prefix("mnt:[")
                .and_then(|s| s.strip_suffix(']'))
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())),
            "invalid mount namespace"
        )
    }
    Ok(())
}
fn reader(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| s.starts_with('/') && s.len() <= 4096 && printable(s))
}
fn commands(body: &Value, version: u8) -> Result<Vec<(String, Value)>> {
    let pin = &body["pin_path"];
    let sources = &body["sources"];
    ensure!(
        pin.is_null() || (reader(pin) && string(body, "pin_path")?.len() <= 1024),
        "invalid pin path"
    );
    let native = version == 4 || (version >= 5 && sources["maps"].get("method").is_some());
    let python = &sources["maps"]["argv"][0];
    if version == 4 {
        ensure!(reader(python), "invalid native reader")
    }
    let mut out = vec![];
    for (role, obj) in [("maps", "map"), ("programs", "prog")] {
        let argv = match (native, version) {
            (true, 4) => json!([python, "-I", "-m", "bpf_map_monitor.native_inventory", role]),
            (true, 5 | 6) => json!({"reader":"libbpf","operation":format!("enumerate-{role}")}),
            _ => json!(["bpftool", "-j", "-n", obj, "show"]),
        };
        out.push((role.into(), argv));
    }
    let bpftool_pin = !native && (version < 5 || sources.get("pin_read").is_none());
    if !pin.is_null() && bpftool_pin {
        out.push((
            "pin".into(),
            json!(["bpftool", "-j", "-n", "map", "show", "pinned", pin]),
        ));
    }
    if version == 2
        || (!pin.is_null()
            && (native || (matches!(version, 3 | 5 | 6) && sources.get("pin_read").is_some())))
    {
        ensure!(!pin.is_null(), "missing pin path");
        let argv = if version >= 5 {
            json!({"reader":"libbpf","operation":"read-pin","path":pin})
        } else {
            let exe = if version == 4 {
                python
            } else {
                &sources["pin_read"]["argv"][0]
            };
            ensure!(reader(exe), "invalid pin reader");
            json!([exe, "-I", "-m", "bpf_map_monitor.pin_metadata", pin])
        };
        out.push(("pin_read".into(), argv));
    }
    if version >= 5 && !native && sources.get("program_refs").is_some() {
        out.push((
            "program_refs".into(),
            json!({"reader":"libbpf","operation":"program-map-ids"}),
        ))
    }
    if version == 3 {
        let argv = &sources["program_refs"]["argv"];
        ensure!(
            reader(&argv[0])
                && reader(&argv[5])
                && argv[5].as_str().unwrap().ends_with("/program-ids.json"),
            "invalid direct program reference source"
        );
        out.push((
            "program_refs".into(),
            json!([
                argv[0],
                "-I",
                "-m",
                "bpf_map_monitor.program_refs",
                "--ids-file",
                argv[5]
            ]),
        ));
    }
    if version == 6 {
        let path = string(&sources["pin_directory"]["method"], "path")?;
        ensure!(super::pins::absolute(path), "invalid pin directory");
        out.push((
            "pin_directory".into(),
            json!({"reader":"libbpf","operation":"scan-pin-directory","path":path}),
        ));
    }
    ensure!(
        sources
            .as_object()
            .is_some_and(|o| o.len() == out.len() && out.iter().all(|(k, _)| o.contains_key(k))),
        "missing or unexpected command records"
    );
    Ok(out)
}
fn receipt(r: &Value, argv: &Value) -> Result<Vec<u8>> {
    let receipt_type = if argv.is_object() { "method" } else { "argv" };
    ensure!(
        fields(
            r,
            &[
                receipt_type,
                "started_at",
                "finished_at",
                "exit_code",
                "failure",
                "error",
                "stdout_b64",
                "stderr_b64",
                "stdout_complete",
                "stderr_complete"
            ]
        ) && r[receipt_type] == *argv,
        "invalid command record or unexpected command"
    );
    for name in ["error", "failure"] {
        ensure!(
            r[name].is_null() || r[name].as_str().is_some_and(|s| s.chars().count() <= 512),
            "invalid command failure"
        )
    }
    ensure!(
        r["exit_code"].is_null()
            || r["exit_code"]
                .as_i64()
                .is_some_and(|x| (-65535..=65535).contains(&x)),
        "invalid command exit code"
    );
    let mut stdout = vec![];
    for (data, complete) in [
        ("stdout_b64", "stdout_complete"),
        ("stderr_b64", "stderr_complete"),
    ] {
        let s = string(r, data)?;
        ensure!(
            s.len() <= MIB.div_ceil(3) * 4 && r[complete].is_boolean(),
            "invalid or oversized command stream"
        );
        let bytes = STANDARD.decode(s)?;
        ensure!(bytes.len() <= MIB, "command stream exceeds 1 MiB");
        if data == "stdout_b64" {
            stdout = bytes
        }
    }
    Ok(stdout)
}
fn bpftool_rows(v: Value, role: &str) -> Result<Vec<Value>> {
    let pin = matches!(role, "pin_read" | "pin");
    let mut rows = match v {
        Value::Array(rows) => rows,
        object @ Value::Object(_) if pin => vec![object],
        _ => bail!("expected an array"),
    };
    ensure!(!pin || rows.len() == 1, "expected one pinned map");
    let mut ids = BTreeSet::new();
    for r in &mut rows {
        ensure!(
            id(&r["id"]) && ids.insert(r["id"].as_u64()),
            "missing or duplicate object ID"
        );
        ensure!(
            id(&r["type"])
                || r["type"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty() && printable(s)),
            "invalid BPF object type"
        );
        ensure!(
            r.get("name").is_none_or(Value::is_string),
            "invalid object name"
        );
        if role == "programs" {
            ensure!(
                r.get("map_ids")
                    .is_none_or(|v| v.as_array().is_some_and(|a| a.iter().all(id))),
                "invalid program map references"
            );
            r.as_object_mut().unwrap().remove("map_refs_check");
        }
    }
    Ok(rows)
}
fn refs(progs: &mut [Value], v: &Value) -> Result<()> {
    let mut ids: Vec<_> = progs
        .iter()
        .map(|p| (&p["id"], p.get("map_ids").is_some()))
        .collect();
    if ids.len() > 4096 {
        ids.sort_by_key(|p| p.1);
        ids.truncate(4096)
    }
    let rows = objects(v)?;
    ensure!(
        !progs.is_empty() && rows.len() == ids.len(),
        "program reference records do not cover the requested IDs"
    );
    let mut by_id = BTreeMap::new();
    let mut total = 0;
    for (r, (pid, _)) in rows.iter().zip(ids) {
        ensure!(
            r["id"] == *pid,
            "program reference record does not match its ID"
        );
        if fields(r, &["id", "tag", "map_ids"]) {
            let list = objects(&r["map_ids"])?;
            total += list.len();
            ensure!(
                hex(&r["tag"], 16) && list.iter().all(id) && total <= 32768,
                "invalid direct program reference list"
            );
        } else {
            ensure!(
                fields(r, &["id", "error", "errno"])
                    && r["error"]
                        .as_str()
                        .is_some_and(|s| !s.is_empty() && s.len() <= 256 && printable(s))
                    && (r["errno"].is_null()
                        || r["errno"].as_u64().is_some_and(|v| (1..=4095).contains(&v))),
                "invalid program error"
            )
        }
        by_id.insert(pid.as_u64().unwrap(), r);
    }
    for p in progs {
        let issue = match by_id.get(&p["id"].as_u64().unwrap()) {
            None => Some(json!("program check limit reached")),
            Some(r) if r.get("error").is_some() => Some(r["error"].clone()),
            Some(r) if !p["tag"].is_null() && p["tag"] != r["tag"] => Some(json!(
                "program tag changed between listing and direct query"
            )),
            Some(r) => {
                p["map_ids"] = r["map_ids"].clone();
                None
            }
        };
        p["map_refs_check"] =
            json!({"status":if issue.is_some(){"unavailable"}else{"verified"},"reason":issue});
    }
    Ok(())
}
pub fn decode(envelope: &Value) -> Result<Value> {
    ensure!(
        fields(envelope, &["id", "observation"]) && hex(&envelope["id"], 64),
        "invalid observation envelope"
    );
    let b = &envelope["observation"];
    ensure!(
        fields(
            b,
            &[
                "schema",
                "pin_path",
                "started_at",
                "finished_at",
                "before",
                "after",
                "sources"
            ]
        ),
        "invalid observation fields"
    );
    let ver = string(b, "schema")?
        .strip_prefix("bpf-map-monitor/map-observation/v")
        .and_then(|s| match s {
            "1" => Some(1),
            "2" => Some(2),
            "3" => Some(3),
            "4" => Some(4),
            "5" => Some(5),
            "6" => Some(6),
            _ => None,
        })
        .context("unsupported observation version")?;
    ensure!(
        format!("{:x}", Sha256::digest(serde_json::to_vec(b)?)) == envelope["id"],
        "observation ID does not match saved evidence"
    );
    check_identity(&b["before"])?;
    check_identity(&b["after"])?;
    let (mut prev, last) = (utc(&b["started_at"])?, utc(&b["finished_at"])?);
    let mut v = selected(
        b,
        &[
            "schema",
            "pin_path",
            "started_at",
            "finished_at",
            "before",
            "after",
        ],
    );
    v["id"] = envelope["id"].clone();
    v["node"] = b["before"]["node"].clone();
    v["maps"] = json!([]);
    v["programs"] = json!([]);
    v["pinned_map"] = Value::Null;
    let mut issues = vec![];
    let mut gaps = vec![];
    for &k in ID_FIELDS {
        v[k] = if b["before"][k] == b["after"][k] {
            b["before"][k].clone()
        } else {
            Value::Null
        };
        if v[k].is_null() {
            issues.push(format!("{k} missing or changed during the observation"))
        }
    }
    v["scope_verified"] = json!(issues.is_empty());
    for (role, argv) in commands(b, ver)? {
        let r = &b["sources"][&role];
        if role == "pin_read" && v["sources"]["pin"]["exit_code"] == 0 {
            bail!("unexpected pin fallback after successful pin command")
        }
        if role == "program_refs" {
            ensure!(
                !objects(&v["programs"])?.is_empty(),
                "program reference source requires an observed program listing"
            )
        }
        let bytes = receipt(r, &argv)?;
        let start = utc(&r["started_at"])?;
        let end = utc(&r["finished_at"])?;
        if !(prev <= start && start <= end && end <= last) {
            gaps.push(role.clone())
        }
        prev = end;
        let mut src = r.clone();
        src["status"] = "unavailable".into();
        src["reason"] = r["failure"].clone();
        let native = matches!(role.as_str(), "maps" | "programs")
            && (ver == 4 || (ver >= 5 && argv.is_object()));
        if native {
            src["backend"] = "libbpf".into()
        }
        if r["exit_code"] == 0
            && r["failure"].is_null()
            && r["error"].is_null()
            && r["stdout_complete"] == true
            && r["stderr_complete"] == true
        {
            let attempt = (|| -> Result<()> {
                let data = json(&bytes)?;
                if role == "pin_directory" {
                    super::pins::directory(&data, string(&argv, "path")?, &mut src)?;
                    v["pin_bindings"] = data["bindings"].clone();
                } else if role == "program_refs" {
                    refs(v["programs"].as_array_mut().unwrap(), &data)?;
                    src["status"] = "ok".into();
                } else {
                    let rows = if native {
                        super::native::rows(&data, &role, &mut src)?
                    } else {
                        src["status"] = "ok".into();
                        bpftool_rows(data, &role)?
                    };
                    if role.starts_with("pin") {
                        v["pinned_map"] = rows.into_iter().next().context("no pinned map")?
                    } else {
                        v[&role] = rows.into()
                    }
                }
                Ok(())
            })();
            if let Err(e) = attempt {
                src["status"] = "invalid".into();
                src["reason"] = e.to_string().into()
            }
        }
        if src["status"] != "ok" {
            if src["reason"].is_null() {
                src["reason"] = "incomplete command evidence".into()
            }
            if role == "pin_directory" || role == "program_refs" {
                if src["status"] == "unavailable" && r["exit_code"].as_i64().is_some_and(|n| n != 0)
                {
                    let buf = STANDARD.decode(string(r, "stderr_b64")?)?;
                    let text = String::from_utf8_lossy(&buf[..buf.len().min(256)]);
                    let text = text.trim();
                    if !text.is_empty() && printable(text) {
                        src["reason"] = text.into()
                    }
                }
                if role == "program_refs" {
                    for p in v["programs"].as_array_mut().unwrap() {
                        p["map_refs_check"] = json!({"status":"unavailable","reason":src["reason"]})
                    }
                }
            }
            let label = if role == "pin" && b["sources"].get("pin_read").is_some() {
                "bpftool pin"
            } else {
                &role
            };
            issues.push(format!(
                "{}: {}",
                label,
                src["reason"].as_str().unwrap_or_default()
            ));
        }
        v["sources"][role] = src;
    }
    v["time_verified"] = json!(gaps.is_empty());
    if !gaps.is_empty() {
        issues.push(format!(
            "UTC times disagree with the sequential capture window: {}",
            gaps.join(", ")
        ))
    }
    v["issues"] = json!(issues);
    Ok(v)
}
