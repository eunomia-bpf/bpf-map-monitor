# bpf-map-monitor

[简体中文](README.zh-CN.md) · [Installation](#installation) · [Tutorial](#tutorial) · [User manual](docs/manual.md)

**bpf-map-monitor lets you inspect and monitor Linux BPF maps from a terminal or a shell script.** A BPF map is a kernel data structure that BPF programs and userspace processes can share. Applications use maps to hold data such as counters, connection state and forwarding rules.

Start with the maps visible on your host. Select one to see which programs reference it, read a value or record activity. You can also start recording before you know the map ID and find a short-lived map afterward.

## The inventory screen

<picture>
  <source media="(max-width: 600px)" srcset="docs/assets/inventory-compact.png">
  <img src="docs/assets/live-inventory.png" alt="Live inventory with map 28 selected by its pin name cilium_ipcache_v2. The details show its kernel name and referencing programs.">
</picture>

## Installation

Install the Linux x86-64 binary from the original repository’s rc.6 release.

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

[Ubuntu and Debian dependencies](CONTRIBUTING.md#prebuilt-binary-requirements) · [Build the current version from source](CONTRIBUTING.md#build-from-source)

## Quick start

Open the live inventory on the Linux host where your BPF application runs. The kernel must have BPF enabled, and the examples use `sudo` to read its BPF objects. For a single snapshot in a script, use the second command.

```sh
sudo bpf-map-monitor
sudo bpf-map-monitor list
```

Use **/** to find a map by name and **A** for actions on the selection. To explore the interface without BPF privileges, run `bpf-map-monitor ui --from docs/assets/inventory.json` from the extracted package or checkout.

## Features

- **[Inspect state](docs/manual.md#inspect-state).** Find a map, see which programs reference it and read a value by key.
- **[Measure usage](docs/manual.md#measure-usage).** Measure map occupancy or count requests and failures over a time window.
- **[Trace events](docs/manual.md#trace-events).** Record which process requested an update or when a map was created and retired.
- **[Compare observations](docs/manual.md#compare-observations).** Compare map inventories, key values or map references at two points in time.

## Tutorial

Open two terminals in the extracted archive or the source directory. The archive includes the compiled demo. When running from source, install its build dependency with `sudo apt install libbpf-dev`.

In the first terminal, load a socket filter on a local UDP socket. Its userspace driver creates a hash map named `lesson_values`, sets key 0 to 10, and waits for your input.

```sh
sudo ./tutorial/run
```

In the second terminal, find that map with the monitor:

```sh
sudo bpf-map-monitor list --filter lesson_values
```

Each lesson shows the monitor commands to run, the action to trigger in the first terminal, and the C code responsible for what you see. Type `quit` in the first terminal to release the demo objects.

1. [Find a map and its program and process](tutorial/01-find-map.md)
2. [Watch the value of one key](tutorial/02-watch-value.md)
3. [Trace a userspace update](tutorial/03-trace-update.md)
4. [Find a short-lived map](tutorial/04-short-lived-map.md)

See the [user manual](docs/manual.md) for supported map types, measurements, recording limits and saved files.

[Report an issue](https://github.com/eunomia-bpf/bpf-map-monitor/issues) · [Contributing](CONTRIBUTING.md) · [Run the tests](https://github.com/eunomia-bpf/bpf-map-monitor/blob/main/tests/README.md)

## License

The monitor uses the [MIT license](LICENSE). The BPF probe for inner-map replacements uses [GPL-2.0-only](LICENSES/GPL-2.0-only.txt). See the individual source headers for the licenses of the other BPF programs.
