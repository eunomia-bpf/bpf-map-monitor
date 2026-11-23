# bpf-map-monitor user manual

[简体中文](manual.zh-CN.md) · [Installation](../README.md#installation) · [Hands-on tutorial](../tutorial/01-find-map.md)

A BPF map is a Linux kernel object that BPF programs and userspace processes can share. Use the interactive inventory to find a map, or use the CLI to query, measure, record and compare maps from a shell. This manual describes the current source tree. Release archives include the manual for the packaged version.

**Tasks** · [Inspect state](#inspect-state) · [Measure usage](#measure-usage) · [Trace events](#trace-events) · [Compare observations](#compare-observations)

**Reference** · [Command reference](#command-reference) · [Saved files](#saved-files) · [Terminal controls](#terminal-controls) · [Runtime and permissions](#runtime-and-permissions)

## Invocation

```text
bpf-map-monitor
bpf-map-monitor COMMAND [OPTIONS] [ARGUMENTS]
bpf-map-monitor COMMAND [SUBCOMMAND] --help
```

In an interactive terminal, run `sudo bpf-map-monitor` on the Linux host running your BPF application. The first screen lists maps visible to your account. Select a row and press **Enter** to inspect it. In a script, use `sudo bpf-map-monitor list` for one snapshot. For help with a specific operation, use its full name, for example `bpf-map-monitor trace operations --help`.

In the examples, replace `ID` with a map ID from your inventory, `PID` with a userspace process ID and `PATH` with an absolute path to a map pinned in the BPF filesystem. Examples using `$MAP_ID` and `$DEMO_PID` use the values printed by the [tutorial workload](../tutorial/01-find-map.md). Live examples require permission to inspect the object. Commands that open the bundled samples under `docs/assets/` run as an ordinary user from the repository root or extracted release directory.

## Inspect state

Use the inventory to find a map, identify the programs and processes linked to it, and read an entry. A map ID identifies a kernel object on the observed host. The same name can appear on several objects.

### Find a map and its references

Search the bundled inventory from the extracted archive or repository root. The last two output lines identify one matching map.

```sh
bpf-map-monitor list --from docs/assets/inventory.json --filter scratch
```

```text
ID  Kernel name  Type  Referencing programs
41  scratch      hash                     1
```

Find the program that directly references map 41.

```sh
bpf-map-monitor relations --from docs/assets/inventory.json --map 41
```

```text
Map #41   scratch   Direct program references
Program #77  classify  sched_cls
Coverage complete   2 listed programs
```

Two programs were listed in the saved scan. One of them, `classify`, directly references map 41. In a partial inventory, `≥N` is a lower bound on the number of referencing programs and `?` means the count is unknown.

For a live scan, run `sudo bpf-map-monitor list`. Narrow the list with `--filter TEXT` or `--type TYPE`. For example, `--sort programs` puts the maps referenced by the most programs first. Other sort fields are `id`, `name`, `type` and `capacity`. In the TUI, **/** filters, **z** sorts and **Enter** opens the selected map.

A kernel name is at most 15 bytes. If different IDs have the same name, try `sudo bpf-map-monitor ui --pin-dir /sys/fs/bpf`, using the directory where the application pins its maps. A pin is a filesystem path that holds a reference to a map. When a verified pin supplies an unambiguous filename for an empty or 15-byte kernel name, the list can show it. Details retain the kernel name and verified paths.

### Look up a process or a pin

In the [first tutorial](../tutorial/01-find-map.md), the demo prints `MAP_ID` and `DEMO_PID`. Copy those assignments into a second terminal while the demo is running.

```sh
sudo bpf-map-monitor relations --map "$MAP_ID"
sudo bpf-map-monitor relations --map "$MAP_ID" --kind process
sudo bpf-map-monitor relations --pid "$DEMO_PID"
```

The first command lists BPF programs that directly reference the map. The second lists accessible processes with an open file descriptor for it. The third follows those descriptors from one process back to its maps. These relationships can persist while the map is idle. To resolve a known pin, pass its absolute path to `relations --pin PATH`. To identify a process that submitted an update, use an [event trace](#trace-events).

### Read and watch an entry

For the demo hash, key zero is four zero bytes. Browse its keys, read that key once, then sample it for ten seconds.

```sh
sudo bpf-map-monitor keys --map "$MAP_ID" --limit 4
sudo bpf-map-monitor read --map "$MAP_ID" --key-hex 00000000
sudo bpf-map-monitor watch --map "$MAP_ID" --key-hex 00000000 --interval 500ms --duration 10s
```

The demo starts with a value of `0x0a` (decimal 10). Type `set 20` in the demo terminal while watching to see `0x14` on a later sample. Samples can miss changes between reads. From the live inventory or map details, **l** browses hash keys. Press **v** for a single read or **W** for a watch, then enter the key or array index at the prompt. [Watch a value](../tutorial/02-watch-value.md)

| Map type | How to read it |
|---|---|
| Hash and LRU hash, including per-CPU variants | Use the complete key from `keys` with `--key-hex`. A walk returns distinct keys in kernel order and can overlap inserts and deletes. |
| Array or per-CPU array | Use `--index 0` for the first slot. Per-CPU maps return one value for each possible CPU. |
| `prog_array`, `array_of_maps`, `hash_of_maps` | A point read returns the referenced program or inner-map ID. Use an index for the arrays. Use `keys` to browse a hash of maps and pass the complete key to `read`. |
| LPM trie, ring buffer, queue or stack | The monitor shows trie metadata. Use `bpftool map lookup` for a longest-prefix query. For a kernel ring buffer, measure pending bytes with `stats occupancy`. The monitor leaves queued records available to their consumer. |

`keys` returns up to eight keys by default. Set `--limit` to return up to 64. For a point read, the key can be up to 512 bytes and the entire value buffer up to 64 KiB, including aligned per-CPU slots.

A missing key or empty reference slot gives `absent`. A failed lookup gives `unavailable` and an error. To follow one object for a watch, the monitor keeps its descriptor open. If starting from a pin, give `--pin PATH` and optionally `--map ID` to check which object the path opens.

### Check write restrictions

Run `sudo bpf-map-monitor access --map "$MAP_ID"` to read the map's creation flags and userspace freeze state. For example, `BPF_F_RDONLY_PROG` makes values read-only to BPF programs. Freezing the map restricts ordinary userspace updates and deletes. To inspect the access mode of a particular process's descriptor, use `relations --map "$MAP_ID" --kind process`.

## Measure usage

Choose the statistic by the quantity you need. Occupancy measures stored data, operation counts measure completed calls, and an application counter measures a quantity defined by the application.

### Measure occupancy

```sh
sudo bpf-map-monitor stats occupancy --map "$MAP_ID" --interval 1s --duration 10s
```

For a hash or LRU hash, each sample counts occupied keys. A per-CPU hash counts a shared key once. Compare the reading with the map's configured capacity to see how much room remains. For a kernel `ringbuf`, the same command measures pending bytes, including record headers and padding. Spikes between samples can go unseen. To count distinct keys encountered during a bounded walk, use `maps count-keys ID`. Concurrent inserts and deletes can change that count during the walk.

### Count requests and failures

```sh
sudo bpf-map-monitor stats operations --map "$MAP_ID" --duration 10s --bucket 500ms
```

Each bucket groups completed userspace `bpf()` requests by operation and return code. A batch counts as one request. With text or JSON output, `--failures` keeps only negative return codes in the report. Omit `--bucket` for totals. A failed lookup may simply mean the key was absent.

For a plain `hash` map, add `--source hash-endpoints` to count returns from specific kernel lookup, update and delete functions. BPF programs can reach these functions too. Nested functions can count the same lookup, so interpret each function's row separately. Counts avoid retaining individual event rows. The probes still run on the covered calls.

### Count CPU map drops

Choose a map with type `cpumap` and substitute its ID for `CPU_MAP_ID`.

```sh
sudo bpf-map-monitor stats drops --map CPU_MAP_ID --interval 1s --duration 10s
```

The readings count packets dropped while entering this map's CPU queues during the observation. A later packet drop in a downstream program occurs beyond this measurement point.

### Calculate an application counter's rate

For example, suppose an application stores a cumulative packet count in array slot 0 as a little-endian unsigned 64-bit integer. Substitute the ID of that array for `COUNTER_MAP_ID`.

```sh
sudo bpf-map-monitor stats counter --map COUNTER_MAP_ID --index 0 --as u64le --unit packets --interval 1s --duration 10s
```

The first reading sets the baseline. Subsequent readings give the increase and packets per second. For a field inside a structure, specify its byte `--offset`. With per-CPU values, the monitor calculates each CPU's increase before adding them. A decrease can indicate a reset or wraparound and makes the total rate for that interval unknown.

## Trace events

Start a trace before the activity you want to capture. Wait for `READY` before triggering the workload. The recording identifies the observation source, operations covered and the time window.

### Identify a userspace writer

```sh
sudo bpf-map-monitor trace operations --map "$MAP_ID" --key-bytes 4 --duration 10s --save updates.jsonl
```

Type `set 20` in the demo terminal. The trace can record the completed update request, process name, PID, return code and up to four leading key bytes. A successful update may store the same value. To see the two update events below, filter the bundled recording as an ordinary user.

```sh
bpf-map-monitor report docs/assets/activity.jsonl --filter update
```

```text
+3.486992s   update  PID 2392  dae   return 0   key 0x00000000
+4.232962s   update  PID 2392  dae   return 0   key 0x00000000
```

In the sample, process `dae` (PID 2392) submitted both updates. The filter selects event rows. The totals still include all four lookups and both updates in the recording.

The trace covers userspace requests that reached an enabled kernel hook. BPF helper calls, writes through BPF value pointers, userspace memory-mapped stores and kernel evictions are outside this source. The report separates retained events, events omitted at the retention limit, detected losses and tracking gaps. A recording without an end record has unknown final totals. [Trace a userspace update](../tutorial/03-trace-update.md)

### Find a short-lived map

```sh
sudo bpf-map-monitor trace lifecycle --duration 30s --save lifetime.jsonl
```

After `READY`, type `temporary` in the demo terminal. When the window closes, run `sudo bpf-map-monitor report lifetime.jsonl --filter lesson_tmp`. Match the `created` and `retiring` rows by map ID. The first records successful userspace creation, the second the start of deferred release for a map observed at creation. You can start without knowing an ID, even from an empty TUI list with **r**. [Find a short-lived map](../tutorial/04-short-lived-map.md)

### Identify the inner map replaced at an array index

Select an `array_of_maps` and substitute its ID for `OUTER_MAP_ID`.

```sh
sudo bpf-map-monitor trace replacements --map OUTER_MAP_ID --index 0 --duration 10s
```

Each event concerns the reference stored at index 0. When the application updates or deletes it, the trace identifies the old and new inner-map IDs where available. An application can publish the same inner map again. Writes to entries inside either inner map are separate operations. With concurrent updates, completion order can differ from the order in which the references changed.

## Compare observations

Use two inventories to compare objects across a reload, or read one key twice to compare values. Inventory comparisons require ordered captures from the same host, boot and mount namespace.

### Compare two inventories

```sh
sudo bpf-map-monitor list --save before.json
# Run or reload the workload before taking the second inventory.
sudo bpf-map-monitor list --save after.json
sudo bpf-map-monitor diff inventory before.json after.json
```

Look for IDs newly seen or no longer seen, changes in metadata and direct program references. The JSON report also groups changes by map type. An ID missing from a partial scan may still exist. A map created and released between two scans requires a [lifecycle trace](#find-a-short-lived-map) to observe its lifetime.

### Compare two readings of one key

```sh
sudo bpf-map-monitor diff value --map "$MAP_ID" --key-hex 00000000 --interval 1s --save pair.json
sudo bpf-map-monitor diff value --from pair.json
```

Both readings use one open map descriptor. The comparison shows whether the key appeared, disappeared or returned different bytes. For per-CPU maps it identifies the CPUs whose readings changed. Equal endpoints allow intermediate writes, including a change followed by restoration of the original value.

### Check a pin across a reload

Set `PIN` to the application's absolute pin path. Capture that exact path in both windows.

```sh
sudo bpf-map-monitor list --include-pin "$PIN" --save pin-before.json
# Reload the application.
sudo bpf-map-monitor list --include-pin "$PIN" --save pin-after.json
sudo bpf-map-monitor diff bindings pin-before.json pin-after.json --pin "$PIN"
```

The report gives the object ID reached through the path at each capture. To check whether the old and new BPF programs referenced those objects, add `--before-program OLD_ID --after-program NEW_ID`. A different map ID shows that the path led to a different object. The same ID at both endpoints leaves the state of its contents between captures unknown.

## Command reference

The forms below follow `bpf-map-monitor`. `TARGET` stands for `--map ID` or `--pin PATH`. `ENTRY` stands for `--index N` or `--key-hex HEX`. Add `--help` after any command for its full options.

| Command form | Result |
|---|---|
| `ui` or `ui --from FILE` | Interactive live inventory or saved result. |
| `list [--save FILE]` or `list --from FILE` | One live or saved inventory. Use `--filter TEXT` or `--type TYPE` to select rows. |
| `relations --map ID [--kind program]`, `relations --map ID --kind process`, `relations --pid PID`, `relations --pin PATH` | Direct programs, process descriptors, maps held by a PID or the map at a path. For saved data add `--from FILE` and select the appropriate inventory or descriptor scan. |
| `access TARGET`, `keys TARGET [--limit N]` | Access restrictions or a bounded list of hash keys. |
| `read TARGET ENTRY`, `watch TARGET ENTRY [--duration TIME]` | One current value or repeated readings of the same entry. |
| `stats occupancy TARGET`, `stats drops TARGET`, `stats operations TARGET` | Occupancy, CPU map enqueue drops or operation counts. Replace `TARGET` with `--from FILE` for a saved measurement of that kind. |
| `stats counter TARGET ENTRY --as ENCODING --unit UNIT`, `stats counter --from FILE` | Field growth and rate. Specify `--offset BYTES` for a field inside a larger value. Supply the field declaration on replay if the readings were saved without one. |
| `trace operations TARGET`, `trace lifecycle`, `trace replacements TARGET --index N` | Userspace requests, host-wide map lifetimes, or changes to an outer-array slot. Add `--duration TIME` to set the window and `--save FILE` to keep it. |
| `diff inventory BEFORE AFTER`, `diff bindings BEFORE AFTER --pin PATH` | Changes between two snapshots, or the map bound to a path in each snapshot. |
| `diff value TARGET ENTRY [--interval TIME]` or `diff value --from FILE` | Comparison of two live readings or a saved pair of readings. |
| `report FILE [--filter TEXT]` | Report on a saved inventory or recording. |

### Additional commands under `maps`

These commands follow `bpf-map-monitor maps`. Their help lists their positional arguments and options.

| Command | When to use it |
|---|---|
| `monitor` | Set the refresh interval with `--interval SECONDS`, browse several saved inventories, or print one inventory with `--once`. |
| `capture`, `list` | Save a live inventory with `capture --out FILE`. In a saved inventory, `list FILE --programs` lists programs and their map IDs. `list FILE --program ID` lists maps referenced by one BPF program. |
| `inspect`, `compare` | Inspect a map in one inventory or compare it across two inventories. Select `--map ID` or the captured `--pin`. Add `--html NEW_FILE` to export the result. |
| `source`, `sources` | `source FILE maps` shows the saved map scan’s status and original output. Other source names include `programs`, `program_refs`, `pin`, `pin_read` and `pin_directory`. `sources` describes what the built-in observation sources cover. |
| `explore` | Open saved inventories in the terminal or export a standalone HTML viewer with `explore FILE --out NEW.html`. |
| `holders` | Save a host-wide scan of visible process map descriptors with `holders --all --out FILE`. Query that scan later with `holders --from FILE --pid PID`. |
| `keys`, `count-keys`, `sample-key`, `access` | List keys, count distinct keys encountered during a bounded hash walk, read an exact key, or inspect access restrictions. `sample-key ID --key-hex HEX --after SECONDS` reads the key twice. |
| `occupancy`, `stats` | Sample hash membership a fixed number of times with `occupancy ID --samples N`. Use `stats ID` to count covered operations. |
| `trace`, `operations` | Record requests or inner-map publications with `trace ID`. Search a saved operation window with `operations FILE --find TEXT`. |
| `record`, `history` | Record a host-wide lifecycle window with `record lifecycle --out FILE`, then select events with `history FILE --name TEXT`. |

### Output and exit status

Text is the default for the top-level commands. Use `--format json` for a structured result or `--format jsonl` for one JSON object per line on commands that offer those formats. A trace can stream JSON Lines as events arrive. To get a single JSON report for the finished trace, save it and run `report FILE --format json`.

The exit status is 0 on success. Commands that evaluate coverage can return 1 along with a partial or unavailable result. Inspect the result’s status and coverage fields when completeness matters. Invalid arguments and execution errors return 2 with a diagnostic on standard error. Interrupting a live trace with **Ctrl-C** closes the recording and normally returns 130.

## Saved files

Choose a new filename when saving. The creating account owns the private file, so a recording created with `sudo` may also require `sudo` to open. Replay itself needs only read access.

| File | Create | Open |
|---|---|---|
| Inventory snapshot (JSON) | `list --save FILE`. The file includes all observed maps even if the printed list is filtered. | `list --from FILE`, `ui --from FILE` or `diff inventory BEFORE AFTER` |
| Inventory session (JSON) | Press **s** in the inventory to save retained snapshots, the selection and filter. The live session retains up to 24 snapshots within 32 MiB. | `ui --from FILE` opens the session at its saved selection. |
| Process descriptor scan (JSON) | `maps holders --all --out FILE` | `relations --pid PID --from FILE` |
| Two readings of one key (JSON) | `diff value --map ID --index 0 --save FILE` | `diff value --from FILE` |
| Time series or trace (JSON Lines) | Pass `--save FILE` to `watch`, `stats` or `trace` commands. | `report FILE` or `ui --from FILE` |

For a recording with a missing end record, the report can show the retained samples or events. Final loss totals may be unknown. Keep the original file to preserve capture times, source metadata and coverage when sharing a report.

To share an inventory as a standalone web page, run `bpf-map-monitor maps explore docs/assets/inventory.json --out inventory.html` and open the new file in a browser.

An inventory recorded with `--pin-dir` uses schema v6. The default inventory uses v5. This version reads inventories from v1 through v6.

## Terminal controls

| Screen | Keys |
|---|---|
| Inventory | **↑/↓** selects a map. **Enter** opens its details. **/** filters by name, pin path, ID or `type:TYPE`. **T** selects a type. **z** opens sorting and **R** reverses the order. |
| Live inventory | **Space** pauses or resumes refreshes. **r** opens host-wide lifecycle recording. **p** finds maps held by a PID. |
| Selected map | **A** lists actions available for the current map. **l** browses keys, **v** reads an entry and **W** watches it. **H** finds file-descriptor holders. **w** opens recording choices. |
| Inventory history | **[** and **]** move between samples, **t** chooses a sample and **f** follows the latest. **h** shows the selected map’s history. **s** saves the session and **o** opens a saved file. |
| Measurement or recording | **Space** holds the displayed rows while collection continues. **Enter** inspects a row. **i** shows source coverage for a recording, **x** stops collection and **s** saves the finished result. |
| Navigation | **?** in the inventory shows keyboard help. **Esc** goes back and **q** at the top level exits. |

## Runtime and permissions

Live collection runs on Linux. The default inventory reader uses the bundled libbpf. With `--backend bpftool`, it calls the installed bpftool for enumeration. With `--backend auto`, it chooses bpftool when it finds an executable on `PATH` and otherwise uses the native reader.

Run live commands with an account permitted to inspect the requested objects. Process relationships come from the descriptors accessible under `/proc`. Pin lookups resolve paths in the current mount namespace. A process may be able to open a particular pin even when host-wide enumeration is restricted. If an inventory is empty or partial, save it with `list --save scan.json`. Run `maps source scan.json maps` to inspect map enumeration, or `maps source scan.json programs` if the missing information is a program reference.

Tracing and kernel hash-membership measurements also need kernel BTF (kernel type information), compatible attachment points and permission to load and attach the relevant probes. A live inspection can hold a map descriptor open until the operation ends, which can delay release of that map. The TUI honors `NO_COLOR` when it is set.
