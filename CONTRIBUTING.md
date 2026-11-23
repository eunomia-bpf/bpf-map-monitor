# Contributing

[简体中文](CONTRIBUTING.zh-CN.md) · [User manual](docs/manual.md)

For a bug report, include the command or terminal action, the expected result and what happened. For live BPF issues, include `bpf-map-monitor --version`, `uname -r`, the architecture, the map type and the permissions used. Replace private keys, values and host details in any recording you share. [Issue tracker](https://github.com/eunomia-bpf/bpf-map-monitor/issues)

## Prebuilt binary requirements

The release binary runs on x86-64 Linux with glibc 2.34 or later, libelf and zlib. To install the runtime libraries and curl for the download, use the command for your distribution.

**Ubuntu 22.04 or Debian 12**

```sh
sudo apt update && sudo apt install ca-certificates curl libelf1 zlib1g
```

**Debian 13**

```sh
sudo apt update && sudo apt install ca-certificates curl libelf1t64 zlib1g
```

Then [download and install the release](README.md#installation). For the interface shown in the README screenshot, build the current source below.

## Build from source

The build requires Rust 1.85 or later, Cargo, a C compiler, Clang with the BPF backend, and Linux, libelf and zlib development headers. On Ubuntu 22.04, Debian 12 and Debian 13, start with the common build dependencies.

```sh
sudo apt update
sudo apt install ca-certificates git build-essential pkg-config clang linux-libc-dev libelf-dev zlib1g-dev
```

Get the source. If you already have a checkout, go straight to the directory containing `Cargo.toml`.

```sh
git clone https://github.com/eunomia-bpf/bpf-map-monitor.git
cd bpf-map-monitor
```

**Ubuntu 22.04** supplies versioned Rust and Cargo commands. Build as your usual user.

```sh
sudo apt install rustc-1.85 cargo-1.85 &&
  RUSTC=rustc-1.85 cargo-1.85 build --locked --release --target-dir target &&
  sudo install -m 755 target/release/bpf-map-monitor /usr/local/bin/bpf-map-monitor
```

**Debian 12 and 13** use the commands `rustc` and `cargo`. If you already have Rust 1.85 or later and Cargo, go straight to the build. Otherwise, check your release with `cat /etc/os-release` and install the matching toolchain.

| Distribution | Command |
| --- | --- |
| Debian 12 (bookworm, amd64) | `sudo apt install rustc-web cargo-web` |
| Debian 13 (trixie, amd64) | `sudo apt install rustc cargo` |

On either Debian release, run the following from the source directory.

```sh
cargo build --locked --release --target-dir target &&
  sudo install -m 755 target/release/bpf-map-monitor /usr/local/bin/bpf-map-monitor
```

To check the installation, run `/usr/local/bin/bpf-map-monitor --version`. From the source directory or the extracted archive, you can also try an offline query. The sample contains a hash map named `scratch` with ID 41.

```sh
bpf-map-monitor list --from docs/assets/inventory.json --filter scratch
```

## Run the checks

Use `cargo test --locked` to run the unprivileged functional suite. On a versioned Ubuntu toolchain use `RUSTC=rustc-1.85 cargo-1.85 test --locked`. With Rustfmt and Clippy installed, `make check` also checks formatting, lint and documentation. The [test guide](https://github.com/eunomia-bpf/bpf-map-monitor/blob/main/tests/README.md) describes each test family and which checks require a live Linux kernel.

## Submit a change

Keep CLI, terminal views and saved-file replay consistent about units, map identity, collection scope and missing data. Add the regression to the test module for the feature you changed. If you introduce a module, describe what it checks in both test guides so the next contributor can find it. Keep sample data small enough to understand and run locally, and update the English and Simplified Chinese documentation together.

## Report a security issue

Use **Report a vulnerability** on the repository’s Security page when available. Otherwise open an issue titled **Private security contact requested** with a way to reach you. Share affected versions, reproduction details and sensitive material privately once a contact is established. [Security page](https://github.com/eunomia-bpf/bpf-map-monitor/security)
