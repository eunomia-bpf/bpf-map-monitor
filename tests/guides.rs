//! Check bilingual user entry points, relative links and runnable tutorial commands.
use std::{collections::BTreeSet, fs, path::Path, process::Command};
fn shell(s: &str) -> Vec<&str> {
    s.split("```sh\n")
        .skip(1)
        .filter_map(|s| s.split_once("\n```").map(|p| p.0))
        .collect()
}
#[test]
fn each_lesson_names_the_real_command_and_teaches_the_same_steps_in_both_languages() {
    let readme = fs::read_to_string("README.md").unwrap();
    for lesson in [
        "01-find-map",
        "02-watch-value",
        "03-trace-update",
        "04-short-lived-map",
    ] {
        let path = format!("tutorial/{lesson}.md");
        let en = fs::read_to_string(&path).unwrap();
        let cn = fs::read_to_string(format!("tutorial/{lesson}.zh-CN.md")).unwrap();
        assert_eq!(shell(&en), shell(&cn), "{lesson}");
        assert!(readme.contains(&path));
        assert!(en.contains("sudo ./tutorial/run"));
        assert!(en.contains("sudo bpf-map-monitor "));
        assert!(en.contains("```c\n"));
    }
}

#[test]
fn manual_output_examples_match_the_bundled_recordings() {
    let examples = [
        "list --from docs/assets/inventory.json --filter scratch",
        "relations --from docs/assets/inventory.json --map 41",
        "report docs/assets/activity.jsonl --filter update",
    ];
    for command in examples {
        let result = Command::new(env!("CARGO_BIN_EXE_bpf-map-monitor"))
            .args(command.split_whitespace())
            .output()
            .unwrap();
        assert!(result.status.success(), "{command}");
        let stdout = String::from_utf8(result.stdout).unwrap();
        let marker = format!("```sh\nbpf-map-monitor {command}\n```\n\n```text\n");
        for path in ["docs/manual.md", "docs/manual.zh-CN.md"] {
            let manual = fs::read_to_string(path).unwrap();
            let excerpt = manual
                .split_once(&marker)
                .and_then(|(_, rest)| rest.split_once("\n```"))
                .unwrap_or_else(|| panic!("{path}: missing example output for {command}"))
                .0;
            assert!(
                !excerpt.is_empty() && format!("\n{stdout}").contains(&format!("\n{excerpt}\n")),
                "{path}: output for {command} differs from the manual\n{stdout}"
            );
        }
    }
}
#[test]
fn user_guide_links_resolve_inside_the_distribution() {
    let mut docs = BTreeSet::from([
        "README.md".to_string(),
        "README.zh-CN.md".into(),
        "CONTRIBUTING.md".into(),
        "CONTRIBUTING.zh-CN.md".into(),
    ]);
    for dir in ["tutorial", "docs"] {
        for f in fs::read_dir(dir).unwrap().flatten() {
            let p = f.path();
            if p.extension().is_some_and(|s| s == "md") {
                docs.insert(p.to_string_lossy().into_owned());
            }
        }
    }
    for file in docs {
        let p = Path::new(&file);
        let md = fs::read_to_string(p).unwrap();
        for tail in md.split("](").skip(1) {
            let link = tail
                .split(')')
                .next()
                .unwrap()
                .split('#')
                .next()
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap_or("");
            if !link.is_empty() && !link.starts_with("https:") && !link.starts_with("http:") {
                assert!(p.parent().unwrap().join(link).exists(), "{file}: {link}")
            }
        }
    }
}
