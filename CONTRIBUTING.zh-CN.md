# 贡献指南

[English](CONTRIBUTING.md) · [使用手册](docs/manual.zh-CN.md)

报告问题时请提供执行的命令或终端操作、预期结果和实际结果。涉及实时 BPF 的问题，请注明 `bpf-map-monitor --version`、`uname -r`、架构、map 类型和运行权限。分享记录前，请替换其中的私有键名、值和主机信息。[问题跟踪](https://github.com/eunomia-bpf/bpf-map-monitor/issues)

## 预编译包运行要求

预编译包适用于 x86-64 Linux，运行时需要 glibc 2.34 或更高版本、libelf 和 zlib。按发行版执行下面的命令，安装运行库和下载所需的 curl。

**Ubuntu 22.04 或 Debian 12**

```sh
sudo apt update && sudo apt install ca-certificates curl libelf1 zlib1g
```

**Debian 13**

```sh
sudo apt update && sudo apt install ca-certificates curl libelf1t64 zlib1g
```

接下来即可[下载并安装预编译包](README.zh-CN.md#安装)。要使用 README 截图中的界面，请按下一节从当前源码构建。

## 从源码构建

编译需要 Rust 1.85 或更高版本、Cargo、C 编译器、支持 BPF 的 Clang，以及 Linux、libelf 和 zlib 的开发头文件。在 Ubuntu 22.04、Debian 12 和 Debian 13 上，先安装通用的构建依赖。

```sh
sudo apt update
sudo apt install ca-certificates git build-essential pkg-config clang linux-libc-dev libelf-dev zlib1g-dev
```

下载源码。如果已经有源码，直接进入含有 `Cargo.toml` 的目录。

```sh
git clone https://github.com/eunomia-bpf/bpf-map-monitor.git
cd bpf-map-monitor
```

**Ubuntu 22.04** 提供带版本号的 Rust 和 Cargo 命令。用普通账户编译程序。

```sh
sudo apt install rustc-1.85 cargo-1.85 &&
  RUSTC=rustc-1.85 cargo-1.85 build --locked --release --target-dir target &&
  sudo install -m 755 target/release/bpf-map-monitor /usr/local/bin/bpf-map-monitor
```

**Debian 12 和 13** 的编译命令都叫 `rustc` 和 `cargo`。如果已经安装 Rust 1.85 或更高版本以及 Cargo，可以直接编译。否则，先用 `cat /etc/os-release` 查看系统版本，再按下表安装。

| 发行版 | 命令 |
| --- | --- |
| Debian 12（bookworm，amd64） | `sudo apt install rustc-web cargo-web` |
| Debian 13（trixie，amd64） | `sudo apt install rustc cargo` |

两个 Debian 版本都在源码目录中执行以下命令。

```sh
cargo build --locked --release --target-dir target &&
  sudo install -m 755 target/release/bpf-map-monitor /usr/local/bin/bpf-map-monitor
```

运行 `/usr/local/bin/bpf-map-monitor --version` 确认安装成功。在源码目录或解压后的目录中，还可以用示例清单验证一次离线查询。应能找到 ID 为 41 的哈希 map `scratch`。

```sh
bpf-map-monitor list --from docs/assets/inventory.json --filter scratch
```

## 运行检查

普通用户可用 `cargo test --locked` 运行功能测试。使用 Ubuntu 的版本化工具链时，命令为 `RUSTC=rustc-1.85 cargo-1.85 test --locked`。安装 Rustfmt 和 Clippy 后，`make check` 还会检查代码格式、静态诊断和文档。[测试指南](https://github.com/eunomia-bpf/bpf-map-monitor/blob/main/tests/README.zh-CN.md)列出各类测试和需要在 Linux 内核上执行的检查。

## 提交改动

确保命令行、终端界面和文件回放对单位、map 身份、采集范围和缺失数据的解释一致。在对应功能的测试文件中补充回归用例。新增测试文件时，在中英文测试指南中写明它验证的行为，方便后续贡献者查找。示例数据应便于读者理解和在本机运行，英文和简体中文文档同步更新。

## 报告安全问题

若仓库的 Security 页面提供 **Report a vulnerability**，请用该入口联系维护者。否则请新建标题为 **Private security contact requested** 的 issue，只留下联系方式。建立私下联系后，再提供受影响版本、复现细节及敏感材料。[安全问题入口](https://github.com/eunomia-bpf/bpf-map-monitor/security)
