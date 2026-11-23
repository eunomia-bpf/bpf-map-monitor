# bpf-map-monitor

[English](README.md) · [安装](#安装) · [动手教程](#动手教程) · [使用手册](docs/manual.zh-CN.md)

**bpf-map-monitor 是 Linux 上的 BPF map 监视器，提供终端交互界面和命令行。** BPF map 是内核维护的数据结构，BPF 程序和用户进程可以通过它共享计数器、连接状态、转发规则等数据。

打开监视器即可浏览本机可见的 map。选中一张，可以查哪些程序引用它、读取一个值，或开始记录活动。如果还不知道 map 的编号，也可以先开启全机日志，事后找回短暂出现的 map。

## 清单界面

<picture>
  <source media="(max-width: 600px)" srcset="docs/assets/inventory-compact.png">
  <img src="docs/assets/live-inventory.png" alt="实时清单通过固定路径的文件名 cilium_ipcache_v2 显示编号 28 的 map。详情列出内核名和直接引用它的程序。">
</picture>

## 安装

在 Linux x86-64 上安装原仓库发布的 rc.6 预编译包。

```sh
version=0.1.0-rc.6
pkg="bpf-map-monitor-$version-linux-x86_64"
url="https://github.com/zhengjieji/bpf-map-monitor/releases/download/v$version"

curl -fsSLO "$url/$pkg.tar.gz" &&
  curl -fsSLO "$url/$pkg.tar.gz.sha256" &&
  sha256sum -c "$pkg.tar.gz.sha256" &&
  tar -xzf "$pkg.tar.gz" &&
  sudo install -m 755 "$pkg/bin/bpf-map-monitor" /usr/local/bin/bpf-map-monitor
```

[Ubuntu 和 Debian 的运行依赖](CONTRIBUTING.zh-CN.md#预编译包运行要求) · [从源码安装当前版本](CONTRIBUTING.zh-CN.md#从源码构建)

## 快速开始

在运行 BPF 应用的 Linux 主机上打开实时清单。内核需启用 BPF，以下命令用 `sudo` 读取内核中的 BPF 对象。如果只想在脚本中输出一次清单，使用第二条命令。

```sh
sudo bpf-map-monitor
sudo bpf-map-monitor list
```

用 **/** 按名称查找 map，按 **A** 查看对所选 map 可以执行的操作。想用普通账户先熟悉界面，可以在源码目录或解压后的目录中运行 `bpf-map-monitor ui --from docs/assets/inventory.json`。

## 主要功能

- **[状态检查](docs/manual.zh-CN.md#状态检查)。** 找到一张 map，查哪些程序引用它，按键读取当前值。
- **[运行统计](docs/manual.zh-CN.md#运行统计)。** 测量 map 占用，或统计一段时间内的请求数和失败数。
- **[事件追踪](docs/manual.zh-CN.md#事件追踪)。** 记录哪个进程发起了更新，或一张 map 何时创建、何时开始释放。
- **[差异分析](docs/manual.zh-CN.md#差异分析)。** 比较两个时点的 map 清单、键值或引用关系。

## 动手教程

打开两个终端，都进入解压后的目录或源码目录。预编译包内已包含演示程序。从源码运行演示时，先用 `sudo apt install libbpf-dev` 安装它的编译依赖。

在第一个终端启动演示应用。它创建一张名为 `lesson_values` 的哈希 map，把键 0 的值设为 10，并把一个读取该键的 BPF 过滤器挂到自己的本地 UDP socket 上。

```sh
sudo ./tutorial/run
```

在第二个终端，用监视器找到这张 map：

```sh
sudo bpf-map-monitor list --filter lesson_values
```

每课都列出要运行的监控命令、需要在第一个终端触发的操作，以及产生结果的 C 代码。学完后，在第一个终端输入 `quit` 即可释放演示对象。

1. [找到一张 map，查看关联的程序和进程](tutorial/01-find-map.zh-CN.md)
2. [观察一个键的值如何变化](tutorial/02-watch-value.zh-CN.md)
3. [追踪一次用户态更新](tutorial/03-trace-update.zh-CN.md)
4. [用日志找回短命 map](tutorial/04-short-lived-map.zh-CN.md)

不同类型的 map 可以读什么、怎样统计和追踪、如何回放记录，见[使用手册](docs/manual.zh-CN.md)。

[反馈问题](https://github.com/eunomia-bpf/bpf-map-monitor/issues) · [参与贡献](CONTRIBUTING.zh-CN.md) · [运行测试](https://github.com/eunomia-bpf/bpf-map-monitor/blob/main/tests/README.zh-CN.md)

## 许可证

监视器使用 [MIT 许可证](LICENSE)。记录内层 map 引用替换的 BPF 探针使用 [GPL-2.0-only](LICENSES/GPL-2.0-only.txt)。其余 BPF 程序的许可见各源文件头部。
