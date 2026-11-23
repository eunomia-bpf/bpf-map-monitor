//! Package the offline explorer and its verified inputs into a local HTML file.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};
fn esc(text: &str) -> String {
    super::safe_multiline(text)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
pub fn context(s: &Sample, c: &Value) -> Result<()> {
    ensure!(
        c["observation_id"] == s.view["id"]
            && ["source", "clock"].iter().all(|k| c[*k]
                .as_str()
                .is_some_and(|t| !t.is_empty() && t.len() <= 1024 && printable(t))),
        "invalid context source or observation identity"
    );
    let text = |v: &Value, n: usize| v.as_str().is_some_and(|s| s.len() <= n);
    if c["schema"] == "bpf-map-monitor/related-evidence/v1" {
        ensure!(
            fields(
                c,
                &[
                    "schema",
                    "observation_id",
                    "source",
                    "clock",
                    "label",
                    "text"
                ]
            ) && c["label"]
                .as_str()
                .is_some_and(|s| !s.is_empty() && s.len() <= 255 && printable(s))
                && text(&c["text"], 128 * 1024),
            "invalid related evidence"
        );
    } else {
        ensure!(
            c["schema"] == "bpf-map-monitor/program-context/v1"
                && fields(
                    c,
                    &[
                        "schema",
                        "observation_id",
                        "source",
                        "clock",
                        "argv",
                        "exit_code",
                        "stdout",
                        "stderr"
                    ]
                )
                && c["exit_code"]
                    .as_i64()
                    .is_some_and(|n| (-65535..=65535).contains(&n))
                && text(&c["stdout"], 128 * 1024)
                && text(&c["stderr"], 128 * 1024),
            "invalid program context"
        );
        let argv = objects(&c["argv"])?;
        ensure!(
            (1..=12).contains(&argv.len())
                && argv.iter().all(|v| v
                    .as_str()
                    .is_some_and(|s| !s.is_empty() && s.len() <= 1024 && printable(s))),
            "invalid context command"
        );
        let tool = argv[0].as_str().unwrap().rsplit('/').next().unwrap();
        let args: Vec<_> = argv[1..].iter().filter_map(Value::as_str).collect();
        let ok = if tool == "xdp-loader" {
            matches!(&args[..], ["status", _])
        } else if tool == "bpftool" {
            let count = args
                .iter()
                .take_while(|v| matches!(**v, "-j" | "-n"))
                .count();
            args[..count].contains(&"-j")
                && match &args[count..] {
                    ["cgroup", "show", path] | ["prog", "show", "pinned", path] => {
                        path.starts_with('/')
                    }
                    ["net", "show", "dev", _] => true,
                    _ => false,
                }
        } else {
            false
        };
        ensure!(ok, "unsupported program context command");
    }
    Ok(())
}
pub fn workspace(a: &Args, s: &Session) -> Result<i32> {
    let out = Path::new(
        a.get("out")
            .context("use --out FILE to export the offline explorer")?,
    );
    let scripts = [
        include_str!("web/maps-json.js"),
        include_str!("web/maps-context.js"),
        include_str!("web/maps-attach.js"),
        include_str!("web/maps-files.js"),
        include_str!("web/maps-explore.js"),
    ];
    let hashes = scripts
        .iter()
        .map(|s| format!("'sha256-{}'", STANDARD.encode(Sha256::digest(s.as_bytes()))))
        .collect::<Vec<_>>()
        .join(" ");
    let policy=format!("default-src 'none'; script-src {hashes}; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; object-src 'none'");
    let items=s.samples.iter().map(|sample| json!({"label":sample.label,"envelope":sample.envelope,"contexts":sample.contexts})).collect::<Vec<_>>();
    let data = json!({"items":items,"version":1,"selection":null})
        .to_string()
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");
    let html = include_str!("web/maps-explore.html")
        .replacen(
            "<head>",
            &format!("<head><meta http-equiv=\"Content-Security-Policy\" content=\"{policy}\">"),
            1,
        )
        .replace(
            "<!--MAPS_CSS-->",
            concat!(
                "<style>",
                include_str!("web/maps-explore.css"),
                include_str!("web/maps-attach.css"),
                "</style>"
            ),
        )
        .replace(
            "<!--MAPS_FILES-->",
            &format!(
                "<script>{}</script>",
                scripts[..4].join("</script><script>")
            ),
        )
        .replace(
            "<!--MAPS_APP-->",
            &format!("<script>{}</script>", scripts[4]),
        )
        .replace(
            "<!--MAPS_DATA-->",
            &format!("<script type=\"application/json\" id=\"maps-data\">{data}</script>"),
        );
    crate::storage::save_bytes(out, html.as_bytes())?;
    writeln!(
        io::stdout().lock(),
        "Saved offline explorer to {}",
        super::safe(&out.display().to_string())
    )?;
    if a.flag("open") {
        let code = std::process::Command::new(if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        })
        .arg(std::path::absolute(out)?)
        .status()?;
        ensure!(code.success(), "opening the browser failed")
    }
    Ok(0)
}
fn pair(page: &mut String, key: &str, value: &Value) {
    page.push_str(&format!(
        "<dt>{}</dt><dd>{}</dd>",
        esc(key),
        esc(&display(value))
    ));
}
fn stream(page: &mut String, source: &Value, side: &str) -> Result<()> {
    let data = string(source, &format!("{side}_b64"))?;
    let bytes = STANDARD.decode(data)?;
    page.push_str(&format!("<h4>{side}</h4>"));
    if bytes.is_empty() {
        page.push_str("<p>0 bytes</p>");
        return Ok(());
    }
    if bytes.len() > 8192 {
        page.push_str(&format!(
            "<p>First 8,192 of {} bytes shown.</p>",
            bytes.len()
        ))
    } else {
        page.push_str(&format!("<p>{} bytes.</p>", bytes.len()))
    }
    let preview = decode_text(&bytes[..bytes.len().min(8192)]);
    page.push_str(&format!("<a download=\"{side}.bin\" href=\"data:application/octet-stream;base64,{data}\">Download exact bytes</a><pre>{}</pre><p>SHA-256 <code>{:x}</code></p>",esc(&preview),Sha256::digest(&bytes)));
    Ok(())
}
pub fn report(out: &Path, v: &Value, samples: &[&Sample]) -> Result<()> {
    let pair_of = samples.len() == 2;
    let records = if pair_of {
        vec![&v["before"], &v["after"]]
    } else {
        vec![v]
    };
    ensure!(
        records
            .iter()
            .zip(samples)
            .all(|(r, s)| r["window"]["id"] == s.view["id"]),
        "report selection and observation IDs differ"
    );
    let style = include_str!("report.css");
    let mut page=format!("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\"><title>BPF map investigation</title><style>{style}</style></head><body><main><header>bpf-map-monitor / Saved map investigation</header><h1>{}</h1><p class=\"next\"><strong>Next step</strong> {}</p>",esc(&display(&v["finding"])),esc(&display(&v["next"])));
    let issues: Vec<_> = records
        .iter()
        .flat_map(|r| r["issues"].as_array().into_iter().flatten())
        .collect();
    if !issues.is_empty() {
        page.push_str("<aside class=\"gaps\"><strong>Evidence gaps</strong><ul>");
        for i in issues {
            page.push_str(&format!("<li>{}</li>", esc(&display(i))))
        }
        page.push_str("</ul></aside>")
    }
    page.push_str(&format!(
        "<h2>Observed bindings</h2><div class=\"{}\">",
        if pair_of { "pair" } else { "single" }
    ));
    let heading = |i| {
        if !pair_of {
            "Observation"
        } else if i == 0 {
            "First observation"
        } else {
            "Second observation"
        }
    };
    for (i, (s, r)) in samples.iter().zip(&records).enumerate() {
        page.push_str(&format!("<article><h3>{}</h3>", heading(i)));
        if pair_of {
            page += &format!("<p>{}</p>", esc(&display(&r["finding"])))
        }
        page.push_str("<dl>");
        for (k, val) in [
            ("Pin", &r["pin"]),
            ("Observed map ID", &r["map_id"]),
            ("Map name", &r["map"]["name"]),
            ("Type", &r["map"]["type"]),
            ("Selected program", &r["program_id"]),
            ("Its reported map IDs", &r["program_map_ids"]),
            ("Programs listing this map", &r["listed_by"]),
        ] {
            if !val.is_null() {
                pair(&mut page, k, val)
            }
        }
        if s.omitted > 0 {
            let desc = if s.omitted == 1 {
                "1 program omitted its map list.".into()
            } else {
                format!("{} programs omitted their map lists.", s.omitted)
            };
            pair(&mut page, "Listing coverage", &json!(desc))
        }
        for (k, n) in [
            ("Node", "node"),
            ("Read started", "started_at"),
            ("Read ended", "finished_at"),
        ] {
            pair(&mut page, k, &s.view[n])
        }
        page.push_str("</dl><details><summary>Machine and boot identity</summary><dl>");
        for (k, n) in [
            ("Machine ID", "machine_id"),
            ("Boot ID", "boot_id"),
            ("Mount namespace", "mount_namespace"),
        ] {
            pair(&mut page, k, &s.view[n])
        }
        page.push_str("</dl></details></article>");
    }
    page.push_str("</div><h2>Source evidence</h2>");
    for (i, s) in samples.iter().enumerate() {
        page += &format!(
            "<section><h3>{}</h3><p>Observation ID <code>{}</code></p>",
            heading(i),
            esc(&display(&s.view["id"]))
        );
        for (role, name) in [
            ("maps", "Map listing"),
            ("programs", "Program listing"),
            ("pin", "Pin lookup"),
            ("pin_read", "Read-only pin metadata"),
            ("program_refs", "Direct kernel program reference queries"),
            ("pin_directory", "Map pins in the selected directory"),
        ] {
            if let Some(r) = s.view["sources"].get(role) {
                page += &format!(
                    "<details><summary>{name} · {}</summary><dl>",
                    esc(&display(&r["status"]))
                );
                if let Some(method) = r.get("method") {
                    pair(&mut page, "Reader", &method["reader"]);
                    pair(&mut page, "Operation", &method["operation"]);
                    if let Some(path) = method.get("path") {
                        pair(&mut page, "Path", path)
                    }
                } else {
                    pair(&mut page, "Command", &r["argv"])
                }
                for (k, f) in [
                    ("Read started", "started_at"),
                    ("Read ended", "finished_at"),
                    ("Exit status", "exit_code"),
                    ("Gap", "reason"),
                    ("Diagnostic", "error"),
                ] {
                    if !r[f].is_null() {
                        pair(&mut page, k, &r[f])
                    }
                }
                for side in ["stdout", "stderr"] {
                    if r[format!("{side}_complete")] == false {
                        pair(
                            &mut page,
                            side,
                            &json!("Only retained bytes are available."),
                        )
                    }
                }
                page.push_str("</dl>");
                stream(&mut page, r, "stdout")?;
                stream(&mut page, r, "stderr")?;
                page.push_str("</details>")
            }
        }
        page.push_str("</section>");
    }
    page.push_str("</main></body></html>");
    crate::storage::save_bytes(out, page.as_bytes())
}
