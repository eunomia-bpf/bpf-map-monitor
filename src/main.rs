mod args;
mod native;
mod probes;
mod records;
mod storage;
mod ui;
mod watch;

use anyhow::Result;
use std::io::IsTerminal;

fn main() -> std::process::ExitCode {
    let code = match args::entry() {
        Ok(code) => code,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe) =>
        {
            0
        }
        Err(error) => {
            eprintln!("{}", serde_json::json!({"error":format!("{error:#}")}));
            2
        }
    };
    std::process::ExitCode::from(code as u8)
}

fn dispatch(a: &args::Args) -> Result<i32> {
    let route: Vec<_> = a.route.iter().map(String::as_str).collect();
    let file = a.get("file").is_some() || !a.many("files").is_empty();
    match route.as_slice() {
        ["ui"] => ui::run(a),
        ["maps", "explore"] if a.get("out").is_none() => ui::run(a),
        ["maps", "monitor"]
            if std::io::stdin().is_terminal()
                && std::io::stdout().is_terminal()
                && !a.flag("once")
                && !a.flag("json")
                && !a.flag("as_json") =>
        {
            ui::run(a)
        }
        ["list"]
        | ["maps", "monitor"]
        | ["relations"]
        | ["maps", "holders"]
        | ["diff", "value"]
            if !file =>
        {
            native::run(a)
        }
        ["read" | "keys" | "access"]
        | ["maps", "capture" | "keys" | "sample-key" | "count-keys" | "access"] => native::run(a),
        ["watch"] | ["stats", "counter"] if !file => watch::run(a),
        ["trace", _] | ["stats", "operations" | "drops" | "occupancy"] if !file => probes::run(a),
        ["maps", "record" | "trace" | "stats" | "occupancy"] => probes::run(a),
        _ => records::run(a),
    }
}
