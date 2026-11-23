use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=bpf");
    for name in ["BPF_CLANG", "BPF_SYS_INCLUDE", "CC"] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    if env::var("CARGO_CFG_TARGET_OS").unwrap() != "linux" {
        return;
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let compiler = env::var_os("BPF_CLANG").unwrap_or_else(|| "clang".into());
    let target = if env::var("CARGO_CFG_TARGET_ENDIAN").unwrap() == "little" {
        "bpfel"
    } else {
        "bpfeb"
    };
    let include = env::var_os("BPF_SYS_INCLUDE")
        .map(PathBuf::from)
        .or_else(|| {
            let cc = env::var_os("CC").unwrap_or_else(|| "cc".into());
            let output = Command::new(cc).arg("-print-multiarch").output().ok()?;
            let triplet = String::from_utf8(output.stdout).ok()?;
            let path = PathBuf::from("/usr/include").join(triplet.trim());
            (output.status.success() && !triplet.trim().is_empty() && path.is_dir()).then_some(path)
        });
    let helpers = PathBuf::from(
        env::var_os("DEP_BPF_INCLUDE").expect("libbpf-sys must export its BPF headers"),
    );
    assert!(
        helpers.join("bpf/bpf_helpers.h").is_file(),
        "libbpf-sys did not install its BPF helper headers"
    );
    for (source, buckets) in [
        ("lifecycle", false),
        ("operations", false),
        ("operations", true),
        ("slot_publish", false),
        ("hash_endpoints", false),
        ("hash_endpoints", true),
        ("ring_backlog", false),
        ("hash_members", false),
        ("cpumap_drops", false),
    ] {
        let mut cmd = Command::new(&compiler);
        cmd.args(["-target", target, "-O2", "-g"]);
        if matches!(source, "operations" | "hash_endpoints" | "slot_publish") {
            cmd.arg("-mcpu=v3");
        }
        if let Some(path) = &include {
            cmd.arg("-isystem").arg(path);
        }
        cmd.arg("-I").arg(&helpers);
        if buckets {
            cmd.arg("-DMAPMON_BUCKETS");
        }
        let suffix = if buckets { "_series" } else { "" };
        let status = cmd
            .arg("-c")
            .arg(format!("bpf/{source}.bpf.c"))
            .arg("-o")
            .arg(out.join(format!("{source}{suffix}.bpf.o")))
            .status()
            .expect("run clang with a BPF backend");
        assert!(status.success(), "failed to compile bpf/{source}.bpf.c. Install clang with a BPF backend and Linux UAPI headers");
    }
}
