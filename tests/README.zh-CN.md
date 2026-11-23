# 测试 bpf-map-monitor

[English](README.md) · [从源码构建](../CONTRIBUTING.zh-CN.md#从源码构建)

默认套件是功能测试。它通过模拟的内核返回、小型录制文件、编译好的 CLI 和真实伪终端检查产品行为，普通用户即可运行。实机探针测试需要 Linux 内核和 BPF 权限。性能测量需要单独运行工作负载。

```sh
make test                         # 全部功能测试
make test-list                    # 列出每个测试的名称
cargo test --test commands        # CLI 行为
cargo test --test terminal        # 终端按键和窗口缩放
cargo test native::               # 内核接口与进程扫描
cargo test --test guides          # 文档和编号教程
make check                        # 格式、Clippy 静态分析和功能测试
```

## 各项测试的用途

| 类别 | 测试位置 | 检查内容 |
| --- | --- | --- |
| CLI | [公开命令](commands.rs)、[参数解析](../src/args.rs) | 帮助、参数校验、退出码、JSON 输出、筛选、程序引用和已保存的测量。 |
| 系统清单 | [采集](../src/native/capture.rs)、[内核接口](../src/native/kernel.rs) | map 和程序的枚举范围、只读文件描述符、不完整的结果、内核实际返回的字段和程序引用。 |
| 检查 map | [读值](../src/native/reader.rs)、[进程持有关系](../src/native/holders.rs)、[文本输出](../src/native/detail.rs) | 完整的键和值、各 CPU 的数据、引用的对象、进程文件描述符身份和终端输出。 |
| 采样与计数器 | [采样测试](../src/watch/tests.rs) | 采样缺口、数据损坏、中断、字节序、实际读数间隔、各 CPU 的计数回退和大整数。 |
| 追踪 | [系统调用](../src/probes/operations.rs)、[哈希表函数](../src/probes/hash.rs)、[槽位替换](../src/probes/replacements.rs) | 返回码、内核事件字段、未知对象身份和各采集来源的区别。这组测试在 Linux 上编译。 |
| 保存与回放 | [录制格式](../src/records/tests.rs)、[文件操作](../src/storage.rs)、[测试样本](fixtures/) | 历史格式、大小上限、损坏或不完整的证据、比较结果、符号链接与禁止覆盖。 |
| TUI | [终端操作](terminal.rs)、[清单排版](../src/ui/layout.rs) | 在伪终端里筛选、检查、调整窗口、排序和退出。检查快捷键是否可见、暂停和恢复时选中行的位置，以及字符宽度和终端控制字符。 |
| 文档 | [指南检查](guides.rs) | 核对本地链接和中英文教程命令。用随包文件运行两份手册中的清单、程序引用和事件示例，逐行比对输出。 |

[固定路径目录扫描](../src/native/pins.rs)的 Linux 测试检查遍历上限、路径处理和权限缺口。[录制测试](../src/records/tests.rs)核对 pin 文件名与 map ID 在回放中的对应关系。

## 网页导出

[map-observations.cjs](browser/map-observations.cjs) 在 Node 中检查 JavaScript 录制读取器。[map-workspace.cjs](browser/map-workspace.cjs) 驱动 Chromium 导入录制、查看固定路径与程序的关联、保存并重新打开导出的页面。

```sh
node tests/browser/map-observations.cjs
node tests/browser/map-workspace.cjs target/release/bpf-map-monitor
```

第二条命令需要 Playwright 和 Chromium。使用非默认安装路径时，用 `PLAYWRIGHT_MODULE` 指定 Playwright 模块，用 `CHROME` 指定浏览器可执行文件。

## 实机验证

在 Linux 上运行[四篇编号教程](../README.zh-CN.md#动手教程)。工作负载在自己的终端打印 map ID 和进程 ID，并等待输入。在第二个终端查询程序引用、进程持有关系、键值、更新事件和生命周期，用负载实际报告的 ID 和操作核对结果。可观测范围取决于内核、权限和负载。

在 Ubuntu 或 Debian 上打包时，先安装[源码构建依赖](../CONTRIBUTING.zh-CN.md#从源码构建)，并为随包演示程序安装 `libbpf-dev`。运行 `make package`。核对生成的 SHA-256 校验值，解压发行包，在源码目录以外运行其中的可执行文件和教程。包中带有编译好的教程负载。提交现场测试结果时，请注明内核、架构和程序版本。
