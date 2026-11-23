# Testing bpf-map-monitor

[简体中文](README.zh-CN.md) · [Building the project](../CONTRIBUTING.md#build-from-source)

The default suite tests the product’s behavior. It uses synthetic kernel responses, small saved recordings, the compiled CLI and a real pseudo-terminal. It runs as an ordinary user. Live probe tests need a Linux kernel and BPF privileges. Performance measurements use a separate workload.

```sh
make test                         # all functional tests
make test-list                    # individual test names
cargo test --test commands        # installed command behavior
cargo test --test terminal        # keyboard navigation and resize
cargo test native::               # kernel interfaces and process scans
cargo test --test guides          # documentation and numbered tutorials
make check                        # formatting, Clippy and functional tests
```

## What each test covers

| Area | Test source | Behavior checked |
| --- | --- | --- |
| CLI | [commands.rs](commands.rs), [argument parser](../src/args.rs) | Help, accepted and rejected arguments, CLI exit status, JSON output, filters, program references and saved measurements. |
| Inventory | [capture](../src/native/capture.rs), [kernel](../src/native/kernel.rs) | Map and program enumeration, scope, read-only FDs, partial results, supported ABI fields and reference queries. |
| Map inspection | [reader](../src/native/reader.rs), [holders](../src/native/holders.rs), [text output](../src/native/detail.rs) | Exact keys and values, per-CPU data, object references, process FD identity and the information printed to a terminal. |
| Sampling and counters | [watch tests](../src/watch/tests.rs) | Missing or corrupt samples, interrupted windows, byte order, rates over actual read times, per-CPU decreases and large integer totals. |
| Tracing | [syscall operations](../src/probes/operations.rs), [hash endpoints](../src/probes/hash.rs), [slot replacements](../src/probes/replacements.rs) | Return codes, kernel event field decoding, unknown object identities and differences between collection sources. These tests compile on Linux. |
| Recording and replay | [recording tests](../src/records/tests.rs), [file handling](../src/storage.rs), [fixtures](fixtures/) | Historical recording versions, byte limits, corrupt or incomplete evidence, comparison semantics, symlink rejection and exclusive output. |
| TUI | [Terminal interaction](terminal.rs), [inventory layout](../src/ui/layout.rs) | Filter, inspect, resize, sort and quit in a pseudo-terminal. Check shortcut visibility, selection stability on pause and resume, character widths and terminal control characters. |
| Documentation | [guides.rs](guides.rs) | Check local links and bilingual tutorial commands. Run the manuals’ inventory, program-reference and event examples against the bundled files and compare the displayed output. |

The [pin directory scanner](../src/native/pins.rs) has Linux tests for bounded traversal, path handling and permission gaps. [Recording tests](../src/records/tests.rs) cover pin names across capture and replay.

## Browser export

[map-observations.cjs](browser/map-observations.cjs) tests the JavaScript recording reader under Node. [map-workspace.cjs](browser/map-workspace.cjs) drives Chromium through importing recordings, inspecting a program binding, saving and reopening the exported workspace.

```sh
node tests/browser/map-observations.cjs
node tests/browser/map-workspace.cjs target/release/bpf-map-monitor
```

The second command needs Playwright and Chromium. Set `PLAYWRIGHT_MODULE` to an installed Playwright module and `CHROME` to the Chromium executable when they are outside their default locations.

## Live verification

Run the [four numbered tutorials](../README.md#tutorial) on Linux. The workload prints its map and process IDs and accepts input in its own terminal. In a second terminal, compare the monitor's program and process relationships, value, update event and lifecycle record with the workload's actual IDs and actions. Kernel support, permissions and load affect which observations are available.

To build the release archive on Ubuntu or Debian, install the [source build dependencies](../CONTRIBUTING.md#build-from-source) and `libbpf-dev` for the bundled demo. Run `make package`, verify the generated SHA-256 checksum, extract the archive and run its executable and tutorial outside the checkout. The archive includes the precompiled tutorial workload. Record the kernel, architecture and executable version when reporting a live result.
