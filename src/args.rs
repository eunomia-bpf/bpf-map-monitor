//! Parse the public interface once, including commands initiated by the TUI.
use anyhow::Result;
use clap::{Arg, ArgAction, ArgGroup, Command};
use std::{collections::BTreeMap, ffi::OsString, io::IsTerminal};

mod commands;

#[derive(Debug, Clone, Default)]
pub struct Args {
    pub route: Vec<String>,
    values: BTreeMap<String, Vec<String>>,
}

impl Args {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.many(key).first().map(String::as_str)
    }
    pub fn flag(&self, key: &str) -> bool {
        self.get(key) == Some("true")
    }
    pub fn many(&self, key: &str) -> &[String] {
        self.values.get(key).map(Vec::as_slice).unwrap_or(&[])
    }
    pub fn parse<I, T>(argv: I) -> std::result::Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        let command = commands::commands();
        let mut args = command.try_get_matches_from(argv)?;
        let mut result = Self::default();
        while let Some((name, sub)) = args.remove_subcommand() {
            result.route.push(name);
            args = sub;
        }
        for id in args.ids() {
            // Argument-group IDs describe validation, not user-supplied values.
            if id.as_str().starts_with("or_") {
                continue;
            }
            if let Ok(Some(values)) = args.try_get_many::<String>(id.as_str()) {
                result
                    .values
                    .insert(id.to_string(), values.cloned().collect());
            } else if let Ok(Some(flag)) = args.try_get_one::<bool>(id.as_str()) {
                result.values.insert(id.to_string(), vec![flag.to_string()]);
            }
        }
        if result.flag("as_json") {
            result.values.insert("format".into(), vec!["json".into()]);
        }
        Ok(result)
    }
}

fn bounded_int(s: &str, lo: u64, hi: u64) -> Result<String, String> {
    s.parse::<u64>()
        .ok()
        .filter(|n| (lo..=hi).contains(n))
        .map(|n| n.to_string())
        .ok_or_else(|| format!("expected an integer from {lo} to {hi}"))
}
fn integer(s: &str) -> Result<String, String> {
    s.parse::<i64>()
        .map(|n| n.to_string())
        .map_err(|_| "expected an integer".into())
}
fn object_id(s: &str) -> Result<String, String> {
    bounded_int(s, 1, u32::MAX.into())
}
fn pid(s: &str) -> Result<String, String> {
    bounded_int(s, 1, i32::MAX as u64)
}
fn index(s: &str) -> Result<String, String> {
    bounded_int(s, 0, u32::MAX.into())
}
fn steps(s: &str) -> Result<String, String> {
    bounded_int(s, 1, 4096)
}
fn key_limit(s: &str) -> Result<String, String> {
    bounded_int(s, 1, 64)
}
fn hex_key(s: &str) -> Result<String, String> {
    let mut key = String::new();
    for part in s.split_ascii_whitespace() {
        if part.len() % 2 != 0 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("expected pairs of hexadecimal digits".into());
        }
        key.push_str(part);
    }
    if !(2..=1024).contains(&key.len()) {
        return Err("expected 1 to 512 key bytes".into());
    }
    Ok(key.to_ascii_lowercase())
}
fn seconds(s: &str) -> Result<f64, String> {
    let n = s
        .parse::<f64>()
        .map_err(|_| "expected seconds".to_string())?;
    if n.is_finite() && n > 0.0 {
        Ok(n)
    } else {
        Err("expected a positive finite duration".into())
    }
}
fn interval(s: &str) -> Result<String, String> {
    seconds(s).map(|n| n.to_string())
}
fn short_wait(s: &str) -> Result<String, String> {
    seconds(s).and_then(|n| {
        if n <= 60.0 {
            Ok(n.to_string())
        } else {
            Err("expected at most 60 seconds".into())
        }
    })
}
fn record_duration(s: &str) -> Result<String, String> {
    seconds(s.strip_suffix('s').unwrap_or(s)).and_then(|n| {
        if (1.0..=300.0).contains(&n) {
            Ok(n.to_string())
        } else {
            Err("expected 1 to 300 seconds".into())
        }
    })
}
fn duration(s: &str) -> Result<String, String> {
    let s = s.trim();
    let (value, scale) = [("ms", 0.001), ("s", 1.0), ("m", 60.0), ("h", 3600.0)]
        .iter()
        .find_map(|(suffix, k)| s.strip_suffix(suffix).map(|v| (v, *k)))
        .unwrap_or((s, 1.0));
    let v = seconds(value)? * scale;
    if (0.1..=3600.0).contains(&v) {
        Ok(v.to_string())
    } else {
        Err("expected a duration from 100ms to 1h".into())
    }
}
pub fn entry() -> Result<i32> {
    let mut argv: Vec<_> = std::env::args_os().collect();
    if argv.len() == 1 && std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        argv.push("ui".into());
    }
    let args = match Args::parse(argv) {
        Ok(v) => v,
        Err(e) => {
            e.print()?;
            return Ok(e.exit_code());
        }
    };
    crate::dispatch(&args)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_command_tree_is_consistent() {
        commands::commands().debug_assert();
    }
    #[test]
    fn aliases_and_selectors() {
        let a = Args::parse([
            "bpf-map-monitor",
            "list",
            "--from",
            "a",
            "--from",
            "b",
            "--json",
        ])
        .unwrap();
        assert_eq!(a.many("files"), ["a", "b"]);
        assert_eq!(a.get("format"), Some("json"));
        assert!(Args::parse(["bpf-map-monitor", "watch", "--map", "0", "--index", "0"]).is_err());
        assert!(Args::parse([
            "bpf-map-monitor",
            "read",
            "--map",
            "1",
            "--index",
            "0",
            "--key-hex",
            "00"
        ])
        .is_err());
        assert_eq!(
            Args::parse([
                "bpf-map-monitor",
                "watch",
                "--map",
                "1",
                "--index",
                "0",
                "--interval",
                "200ms"
            ])
            .unwrap()
            .get("interval"),
            Some("0.2")
        );
    }
}
